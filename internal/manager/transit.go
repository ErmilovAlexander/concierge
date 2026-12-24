package manager

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/seal"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const MaxTransitSize = 128 << 10
const transitOverhead = 28 // 12-byte GCM nonce and a 16-byte authentication tag.

type TransitMetadata struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	LatestVersion int64  `json:"latest_version"`
}

func (m *Manager) TransitKey(ctx context.Context, rawID, name, operation string) (TransitMetadata, error) {
	project, err := secretRef(rawID, name)
	if err != nil {
		return TransitMetadata{}, err
	}
	result := TransitMetadata{Name: name, Type: "aes256-gcm96"}
	err = m.audited(ctx, project, auditData{Action: "transit.key." + operation, Name: name}, func(tx pgx.Tx, entry *auditData) error {
		if err := m.authorize(ctx, tx, project, api.Role_ROLE_ADMIN); err != nil {
			return err
		}
		if operation == "create" || operation == "rotate" {
			if err := ensureActiveProject(ctx, tx, project); err != nil {
				return err
			}
		}
		return m.withKey(ctx, tx, func(generation uuid.UUID, master []byte) error {
			if operation == "create" {
				id := uuid.New()
				insert, err := tx.Exec(ctx, `INSERT INTO transit_keys (id, project_id, name, latest_version)
					VALUES ($1, $2, $3, 1) ON CONFLICT (project_id, name) DO NOTHING`, id, project, name)
				if err != nil {
					return err
				}
				if insert.RowsAffected() == 1 {
					if err := m.storeTransitKey(ctx, tx, master, generation, project, id, 1); err != nil {
						return err
					}
				}
			}
			query := `SELECT id, latest_version FROM transit_keys WHERE project_id=$1 AND name=$2`
			if operation == "rotate" {
				query += ` FOR UPDATE`
			}
			var id uuid.UUID
			if err := tx.QueryRow(ctx, query, project, name).Scan(&id, &result.LatestVersion); err != nil {
				return transitNotFound(err)
			}
			if operation == "rotate" {
				result.LatestVersion++
				if err := m.storeTransitKey(ctx, tx, master, generation, project, id, result.LatestVersion); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE transit_keys SET latest_version=$2 WHERE id=$1`, id, result.LatestVersion); err != nil {
					return err
				}
			}
			entry.Version = uint64(result.LatestVersion)
			return nil
		})
	})
	return result, err
}

func (m *Manager) storeTransitKey(ctx context.Context, tx pgx.Tx, master []byte, generation, project, id uuid.UUID, version int64) error {
	material := seal.RandomKey()
	defer clear(material)
	encrypted, wrapped, err := m.suite.Encrypt(master, material, project, id, uint64(version))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO transit_key_versions (key_id,version,kek_id,encryption_suite,encrypted_key,wrapped_dek)
		VALUES ($1,$2,$3,$4,$5,$6)`, id, version, generation, string(m.suite), encrypted, wrapped)
	return err
}

func transitNotFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return status.Error(codes.NotFound, "transit key or version not found")
	}
	return err
}

func transitAEAD(material []byte) (cipher.AEAD, error) {
	if len(material) != seal.KeySize {
		return nil, errors.New("invalid transit key size")
	}
	block, err := aes.NewCipher(material)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func transitAAD(project, key uuid.UUID, version int64) []byte {
	aad := append([]byte("concierge/transit/v1\x00"), project[:]...)
	aad = append(aad, key[:]...)
	return binary.BigEndian.AppendUint64(aad, uint64(version))
}

func (m *Manager) useTransitKey(ctx context.Context, rawID, name, operation string, version int64, use func(cipher.AEAD, []byte, int64) error) error {
	project, err := secretRef(rawID, name)
	if err != nil {
		return err
	}
	return m.audited(ctx, project, auditData{Action: "transit." + operation, Name: name, Version: uint64(version)}, func(tx pgx.Tx, entry *auditData) error {
		if err := m.authorizePath(ctx, tx, project, "transit/"+operation+"/"+name, api.Role_ROLE_READER); err != nil {
			return err
		}
		return m.withKey(ctx, tx, func(generation uuid.UUID, master []byte) error {
			var id, storedGeneration uuid.UUID
			var latest int64
			if err := tx.QueryRow(ctx, `SELECT id,latest_version FROM transit_keys WHERE project_id=$1 AND name=$2 FOR SHARE`, project, name).Scan(&id, &latest); err != nil {
				return transitNotFound(err)
			}
			if version == 0 {
				version = latest
			}
			entry.Version = uint64(version)
			var encrypted, wrapped []byte
			var suite string
			if err := tx.QueryRow(ctx, `SELECT kek_id,encryption_suite,encrypted_key,wrapped_dek FROM transit_key_versions
				WHERE key_id=$1 AND version=$2`, id, version).Scan(&storedGeneration, &suite, &encrypted, &wrapped); err != nil {
				return transitNotFound(err)
			}
			if storedGeneration != generation {
				return status.Error(codes.FailedPrecondition, "transit key generation unavailable")
			}
			if operation == "encrypt" {
				updated, err := tx.Exec(ctx, `UPDATE transit_key_versions SET encryptions=encryptions+1
					WHERE key_id=$1 AND version=$2 AND encryptions<4294967295`, id, version)
				if err != nil {
					return err
				}
				if updated.RowsAffected() == 0 {
					return status.Error(codes.ResourceExhausted, "rotate the transit key before encrypting")
				}
			}
			material, err := seal.Suite(suite).Decrypt(master, encrypted, wrapped, project, id, uint64(version))
			if err != nil {
				return err
			}
			defer clear(material)
			aead, err := transitAEAD(material)
			if err != nil {
				return err
			}
			return use(aead, transitAAD(project, id, version), version)
		})
	})
}

func (m *Manager) TransitEncrypt(ctx context.Context, project, name string, plaintext []byte, version int64) (string, error) {
	if len(plaintext) > MaxTransitSize || version < 0 {
		return "", status.Error(codes.InvalidArgument, "invalid plaintext size or key version")
	}
	var ciphertext string
	err := m.useTransitKey(ctx, project, name, "encrypt", version, func(aead cipher.AEAD, aad []byte, version int64) error {
		ciphertext = fmt.Sprintf("vault:v%d:%s", version, base64.StdEncoding.EncodeToString(aead.Seal(nil, nil, plaintext, aad)))
		return nil
	})
	if err != nil {
		return "", err
	}
	return ciphertext, nil
}

func (m *Manager) TransitDecrypt(ctx context.Context, project, name, ciphertext string) ([]byte, error) {
	versionText, encoded, ok := strings.Cut(strings.TrimPrefix(ciphertext, "vault:v"), ":")
	version, err := strconv.ParseInt(versionText, 10, 64)
	if !strings.HasPrefix(ciphertext, "vault:v") || !ok || err != nil || version < 1 ||
		strconv.FormatInt(version, 10) != versionText || len(encoded) > base64.StdEncoding.EncodedLen(MaxTransitSize+transitOverhead) {
		return nil, status.Error(codes.InvalidArgument, "invalid transit ciphertext")
	}
	sealed, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(sealed) < transitOverhead || len(sealed) > MaxTransitSize+transitOverhead {
		return nil, status.Error(codes.InvalidArgument, "invalid transit ciphertext")
	}
	var plaintext []byte
	err = m.useTransitKey(ctx, project, name, "decrypt", version, func(aead cipher.AEAD, aad []byte, _ int64) error {
		var err error
		plaintext, err = aead.Open(nil, nil, sealed, aad)
		if err != nil {
			return status.Error(codes.InvalidArgument, "invalid transit ciphertext")
		}
		return nil
	})
	if err != nil {
		clear(plaintext)
		return nil, err
	}
	return plaintext, nil
}
