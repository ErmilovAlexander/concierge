package manager

import (
	"context"
	"errors"
	"math"
	"regexp"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/seal"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const MaxSecretSize = 256 << 10
const MaxSecretTTL = 31 * 24 * 60 * 60

var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidName(name string) bool { return namePattern.MatchString(name) }

func projectID(s string) (uuid.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil || id == uuid.Nil || id.String() != s {
		return uuid.Nil, status.Error(codes.InvalidArgument, "invalid project id")
	}
	return id, nil
}

func secretRef(rawID, name string) (uuid.UUID, error) {
	if !ValidName(name) {
		return uuid.Nil, status.Error(codes.InvalidArgument, "invalid secret name")
	}
	return projectID(rawID)
}

func limit(n uint32) int {
	if n == 0 {
		return 50
	}
	return min(int(n), 100)
}

func (m *Manager) ListSecrets(ctx context.Context, req *api.ListSecretsRequest) (*api.ListSecretsResponse, error) {
	id, err := projectID(req.ProjectId)
	if err != nil {
		return nil, err
	}
	if req.AfterName != "" && !ValidName(req.AfterName) {
		return nil, status.Error(codes.InvalidArgument, "invalid pagination cursor")
	}
	reply := &api.ListSecretsResponse{}
	page := limit(req.Limit)
	err = m.audited(ctx, id, auditData{Action: "secret.list"}, func(tx pgx.Tx, _ *auditData) error {
		broad := m.authorize(ctx, tx, id, api.Role_ROLE_READER)
		if broad != nil && status.Code(broad) != codes.PermissionDenied {
			return broad
		}
		actor := Actor(ctx)
		if broad != nil {
			var allowed bool
			err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM projects p JOIN path_grants g ON p.id=g.project_id
				WHERE p.id=$1 AND ($2='' OR p.namespace=$2) AND g.principal=ANY($3::text[]))`, id, actor.Namespace, actor.principals()).Scan(&allowed)
			if err != nil {
				return err
			}
			if !allowed {
				return broad
			}
		}
		if err := ensureActiveProject(ctx, tx, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT name,current_version,updated_at FROM secrets s
			WHERE project_id=$1 AND name>$2 AND ($4 OR EXISTS (SELECT FROM path_grants g
				WHERE g.project_id=s.project_id AND g.principal=ANY($5::text[]) AND g.path='kv/' || s.name))
			ORDER BY name LIMIT $3`, id, req.AfterName, page+1, broad == nil, actor.principals())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			result := &api.Secret{}
			var number int64
			var stamp time.Time
			if err := rows.Scan(&result.Name, &number, &stamp); err != nil {
				return err
			}
			result.CurrentVersion, result.UpdatedAt = uint64(number), timestamppb.New(stamp)
			reply.Secrets = append(reply.Secrets, result)
		}
		if len(reply.Secrets) > page {
			reply.Secrets = reply.Secrets[:page]
			reply.NextAfterName = reply.Secrets[page-1].Name
		}
		return rows.Err()
	})
	return reply, err
}

func getVersion(ctx context.Context, tx pgx.Tx, secretID uuid.UUID, requested uint64, generation uuid.UUID) (*api.Version, []byte, []byte, error) {
	var number, original int64
	var stamp time.Time
	var encrypted, wrapped []byte
	var suite string
	var keyID uuid.UUID
	var deleted, expiry *time.Time
	var destroyed, expired bool
	err := tx.QueryRow(ctx, `SELECT version,created_at,coalesce(rolled_back_from,0),ciphertext,wrapped_dek,encryption_suite,kek_id,deleted_at,destroyed,
			expires_at,coalesce(expires_at<=clock_timestamp(),false)
		FROM secret_versions WHERE secret_id=$1 AND version=$2`, secretID, int64(requested)).
		Scan(&number, &stamp, &original, &encrypted, &wrapped, &suite, &keyID, &deleted, &destroyed, &expiry, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		err = status.Error(codes.NotFound, "version not found")
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if deleted != nil || destroyed || expired {
		return nil, nil, nil, status.Error(codes.NotFound, "version is unavailable")
	}
	if keyID != generation {
		return nil, nil, nil, status.Error(codes.FailedPrecondition, "secret version requires a different master key generation")
	}
	return &api.Version{Number: uint64(number), CreatedAt: timestamppb.New(stamp), RolledBackFrom: uint64(original), EncryptionSuite: suite, ExpiresAt: optionalTimestamp(expiry)},
		encrypted, wrapped, nil
}

func findSecret(ctx context.Context, tx pgx.Tx, project uuid.UUID, name string, lock bool) (uuid.UUID, uint64, error) {
	var id uuid.UUID
	var version int64
	query := "SELECT id,current_version FROM secrets WHERE project_id=$1 AND name=$2"
	if lock {
		query += " FOR UPDATE"
	}
	err := tx.QueryRow(ctx, query, project, name).Scan(&id, &version)
	return id, uint64(version), err
}

func (m *Manager) ReadSecret(ctx context.Context, req *api.ReadSecretRequest) (*api.SecretValue, error) {
	project, err := secretRef(req.ProjectId, req.Name)
	if err != nil {
		return nil, err
	}
	if req.Version > math.MaxInt64 {
		return nil, status.Error(codes.InvalidArgument, "invalid version")
	}
	reply := &api.SecretValue{}
	err = m.audited(ctx, project, auditData{Action: "secret.read", Name: req.Name}, func(tx pgx.Tx, audit *auditData) error {
		if err := m.authorizePath(ctx, tx, project, "kv/"+req.Name, api.Role_ROLE_READER); err != nil {
			return err
		}
		return m.withKey(ctx, tx, func(generation uuid.UUID, key []byte) error {
			id, current, err := findSecret(ctx, tx, project, req.Name, false)
			if errors.Is(err, pgx.ErrNoRows) {
				return status.Error(codes.NotFound, "secret not found")
			}
			if err != nil {
				return err
			}
			requested := req.Version
			if requested == 0 {
				requested = current
			}
			audit.Version = requested
			version, encrypted, wrapped, err := getVersion(ctx, tx, id, requested, generation)
			if err != nil {
				return err
			}
			reply.Version = version
			reply.Value, err = seal.Suite(version.EncryptionSuite).Decrypt(key, encrypted, wrapped, project, id, version.Number)
			return err
		})
	})
	if err != nil {
		clear(reply.Value)
		return nil, err
	}
	return reply, nil
}

func (m *Manager) WriteSecret(ctx context.Context, req *api.WriteSecretRequest) (*api.Version, error) {
	defer clear(req.Value)
	if len(req.Value) > MaxSecretSize {
		return nil, status.Error(codes.InvalidArgument, "secret exceeds 256 KiB")
	}
	if req.TtlSeconds > MaxSecretTTL {
		return nil, status.Error(codes.InvalidArgument, "secret TTL exceeds 31 days")
	}
	return m.update(ctx, req.ProjectId, req.Name, req.Value, req.ExpectedVersion, 0, req.TtlSeconds)
}

func (m *Manager) Rollback(ctx context.Context, req *api.RollbackRequest) (*api.Version, error) {
	if req.Version == 0 || req.Version > math.MaxInt64 {
		return nil, status.Error(codes.InvalidArgument, "rollback requires a valid version")
	}
	return m.update(ctx, req.ProjectId, req.Name, nil, req.ExpectedVersion, req.Version, 0)
}

func (m *Manager) update(ctx context.Context, rawID, name string, value []byte, expected *uint64, original uint64, ttl uint32) (*api.Version, error) {
	project, err := secretRef(rawID, name)
	if err != nil {
		return nil, err
	}
	action := "secret.write"
	if original != 0 {
		action = "secret.rollback"
	}
	var reply *api.Version
	err = m.audited(ctx, project, auditData{Action: action, Name: name}, func(tx pgx.Tx, audit *auditData) error {
		if err := m.authorizePath(ctx, tx, project, "kv/"+name, api.Role_ROLE_WRITER); err != nil {
			return err
		}
		return m.withKey(ctx, tx, func(generation uuid.UUID, key []byte) error {
			// Serialize creation and updates of this name even before the metadata row exists.
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 21))", rawID+"/"+name); err != nil {
				return err
			}
			id, current, err := findSecret(ctx, tx, project, name, true)
			exists := err == nil
			if !exists && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if expected != nil && *expected != current {
				return status.Error(codes.Aborted, "current version changed")
			}
			if !exists {
				if original != 0 {
					return status.Error(codes.NotFound, "secret not found")
				}
				id = uuid.New()
				if _, err = tx.Exec(ctx, "INSERT INTO secrets(id,project_id,name,current_version) VALUES($1,$2,$3,1)",
					id, project, name); err != nil {
					return err
				}
			}
			if current >= math.MaxInt64 {
				return status.Error(codes.ResourceExhausted, "version space exhausted")
			}
			plain := value
			var sourceExpiry *time.Time
			if original != 0 {
				source, encrypted, wrapped, err := getVersion(ctx, tx, id, original, generation)
				if err != nil {
					return err
				}
				plain, err = seal.Suite(source.EncryptionSuite).Decrypt(key, encrypted, wrapped, project, id, original)
				if err != nil {
					return err
				}
				defer clear(plain)
				if source.ExpiresAt != nil {
					expires := source.ExpiresAt.AsTime()
					sourceExpiry = &expires
				}
			}
			number := current + 1
			encrypted, wrapped, err := m.suite.Encrypt(key, plain, project, id, number)
			if err != nil {
				return err
			}
			var stamp time.Time
			var expiry *time.Time
			err = tx.QueryRow(ctx, `INSERT INTO secret_versions(secret_id,version,ciphertext,wrapped_dek,rolled_back_from,encryption_suite,kek_id,expires_at)
				VALUES($1,$2,$3,$4,nullif($5,0),$6,$7,coalesce($8::timestamptz,
					CASE WHEN $9::integer>0 THEN clock_timestamp()+$9*interval '1 second' END))
				RETURNING created_at,expires_at`, id, int64(number), encrypted, wrapped, int64(original), string(m.suite), generation, sourceExpiry, int32(ttl)).Scan(&stamp, &expiry)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, "UPDATE secrets SET current_version=$2,updated_at=$3 WHERE id=$1", id, int64(number), stamp)
			reply = &api.Version{Number: number, CreatedAt: timestamppb.New(stamp), RolledBackFrom: original, EncryptionSuite: string(m.suite), ExpiresAt: optionalTimestamp(expiry)}
			audit.Version = number
			return err
		})
	})
	return reply, err
}

func (m *Manager) ListVersions(ctx context.Context, req *api.SecretRef) (*api.ListVersionsResponse, error) {
	project, err := secretRef(req.ProjectId, req.Name)
	if err != nil {
		return nil, err
	}
	if req.BeforeVersion > math.MaxInt64 {
		return nil, status.Error(codes.InvalidArgument, "invalid version cursor")
	}
	page := limit(req.Limit)
	reply := &api.ListVersionsResponse{}
	err = m.audited(ctx, project, auditData{Action: "secret.versions", Name: req.Name}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorizePath(ctx, tx, project, "kv/"+req.Name, api.Role_ROLE_READER); err != nil {
			return err
		}
		id, _, err := findSecret(ctx, tx, project, req.Name, false)
		if errors.Is(err, pgx.ErrNoRows) {
			return status.Error(codes.NotFound, "secret not found")
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT version,created_at,coalesce(rolled_back_from,0),encryption_suite,deleted_at,destroyed,expires_at
			FROM secret_versions WHERE secret_id=$1 AND ($2::bigint=0 OR version<$2)
			ORDER BY version DESC LIMIT $3`, id, int64(req.BeforeVersion), page+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var number, original int64
			var stamp time.Time
			var deleted, expiry *time.Time
			var suite string
			v := &api.Version{}
			if err := rows.Scan(&number, &stamp, &original, &suite, &deleted, &v.Destroyed, &expiry); err != nil {
				return err
			}
			v.Number, v.CreatedAt, v.RolledBackFrom, v.EncryptionSuite = uint64(number), timestamppb.New(stamp), uint64(original), suite
			if deleted != nil {
				v.DeletedAt = timestamppb.New(*deleted)
			}
			v.ExpiresAt = optionalTimestamp(expiry)
			reply.Versions = append(reply.Versions, v)
		}
		if len(reply.Versions) > page {
			reply.Versions = reply.Versions[:page]
			reply.NextBeforeVersion = reply.Versions[page-1].Number
		}
		return rows.Err()
	})
	return reply, err
}

func optionalTimestamp(value *time.Time) *timestamppb.Timestamp {
	if value == nil {
		return nil
	}
	return timestamppb.New(*value)
}
