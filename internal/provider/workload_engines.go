package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"example.com/secret-manager/internal/auth"
	"example.com/secret-manager/internal/manager"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type KubernetesEngine struct {
	client                       *auth.Kubernetes
	namespace, account, audience string
}

func NewKubernetesEngine(client *auth.Kubernetes, namespace, account, audience string) (*KubernetesEngine, error) {
	if client == nil || !manager.ValidName(namespace) || !manager.ValidName(account) || audience == "" || len(audience) > 256 || strings.ContainsAny(audience, " \t\r\n") {
		return nil, errors.New("Kubernetes engine requires a valid target namespace, service account and audience")
	}
	return &KubernetesEngine{client: client, namespace: namespace, account: account, audience: audience}, nil
}

func (e *KubernetesEngine) token(m *manager.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			TTL int `json:"ttlSeconds"`
		}
		if err := readBody(w, r, &input); err != nil {
			writeResult(w, nil, err)
			return
		}
		ctx := r.Context()
		var result auth.ServiceAccountToken
		err := m.UseEngineInNamespace(ctx, r.PathValue("project"), manager.KubernetesTokenPath, "kubernetes.token.issue", e.namespace,
			func(ctx context.Context) error {
				var err error
				result, err = e.client.RequestServiceAccountToken(ctx, e.namespace, e.account, e.audience, input.TTL)
				return err
			})
		writeResult(w, result, err)
	}
}

type SSHIssuer struct {
	signer    ssh.Signer
	principal string
}

func LoadSSHIssuer(keyFile, principal string) (*SSHIssuer, error) {
	if !manager.ValidName(principal) || principal == "root" {
		return nil, errors.New("SSH issuer requires a configured non-root login")
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, errors.New("SSH CA key unavailable")
	}
	defer clear(key)
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, errors.New("SSH CA key invalid")
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("SSH CA requires an Ed25519 signing key")
	}
	return &SSHIssuer{signer: signer, principal: principal}, nil
}

type sshCertificate struct {
	Certificate string    `json:"certificate"`
	CA          string    `json:"ca"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

func (i *SSHIssuer) issue(raw, caller string, ttl int) (sshCertificate, error) {
	if ttl < 60 || ttl > 3600 {
		return sshCertificate{}, status.Error(codes.InvalidArgument, "SSH TTL must be between 60 and 3600 seconds")
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return sshCertificate{}, status.Error(codes.InvalidArgument, "submit one SSH public key without options")
	}
	if key.Type() != ssh.KeyAlgoED25519 {
		return sshCertificate{}, status.Error(codes.InvalidArgument, "SSH client requires an Ed25519 public key")
	}
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return sshCertificate{}, status.Error(codes.Internal, "SSH serial unavailable")
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(time.Duration(ttl) * time.Second)
	cert := &ssh.Certificate{
		Key: key, Serial: binary.BigEndian.Uint64(random[:]), CertType: ssh.UserCert, KeyId: caller,
		ValidPrincipals: []string{i.principal}, ValidAfter: uint64(now.Unix()), ValidBefore: uint64(expires.Unix()),
	}
	if err := cert.SignCert(rand.Reader, i.signer); err != nil {
		return sshCertificate{}, status.Error(codes.Internal, "SSH signing failed")
	}
	return sshCertificate{Certificate: string(ssh.MarshalAuthorizedKey(cert)), CA: string(ssh.MarshalAuthorizedKey(i.signer.PublicKey())), ExpiresAt: expires}, nil
}

func (i *SSHIssuer) sign(m *manager.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Key string `json:"publicKey"`
			TTL int    `json:"ttlSeconds"`
		}
		if err := readBody(w, r, &input); err != nil {
			writeResult(w, nil, err)
			return
		}
		ctx := r.Context()
		project := r.PathValue("project")
		var result sshCertificate
		err := m.UseEngine(ctx, project, manager.SSHCertificatePath, "ssh.issue", func(ctx context.Context) error {
			var err error
			result, err = i.issue(input.Key, project+":"+manager.Actor(ctx).Principal, input.TTL)
			return err
		})
		writeResult(w, result, err)
	}
}
