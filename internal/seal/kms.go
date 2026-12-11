package seal

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	kms "k8s.io/kms/apis/v2"
)

type Envelope struct {
	Ciphertext  []byte
	KeyID       string
	Annotations map[string][]byte
}

type KMS interface {
	Wrap(context.Context, []byte) (Envelope, error)
	Unwrap(context.Context, Envelope) ([]byte, error)
}

type KMSv2 struct {
	client kms.KeyManagementServiceClient
	conn   *grpc.ClientConn
}

func ConnectKMS(socket string) (*KMSv2, error) {
	if !filepath.IsAbs(socket) {
		return nil, errors.New("KMS socket must be an absolute path")
	}
	conn, err := grpc.NewClient("passthrough:///kms-v2", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}))
	if err != nil {
		return nil, err
	}
	return &KMSv2{client: kms.NewKeyManagementServiceClient(conn), conn: conn}, nil
}

func (k *KMSv2) Close() error { return k.conn.Close() }

func (k *KMSv2) Wrap(ctx context.Context, key []byte) (Envelope, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	state, err := k.client.Status(ctx, &kms.StatusRequest{})
	if err != nil {
		return Envelope{}, err
	}
	if state.Version != "v2" || state.Healthz != "ok" || state.KeyId == "" {
		return Envelope{}, errors.New("KMS v2 provider is unhealthy")
	}
	reply, err := k.client.Encrypt(ctx, &kms.EncryptRequest{Uid: uuid.NewString(), Plaintext: key})
	if err != nil {
		return Envelope{}, err
	}
	if reply.KeyId != state.KeyId || len(reply.Ciphertext) == 0 || len(reply.Ciphertext) > 1024 {
		return Envelope{}, errors.New("invalid KMS v2 Encrypt response")
	}
	if reply.Annotations == nil {
		reply.Annotations = map[string][]byte{}
	}
	return Envelope{Ciphertext: reply.Ciphertext, KeyID: reply.KeyId, Annotations: reply.Annotations}, nil
}

func (k *KMSv2) Unwrap(ctx context.Context, data Envelope) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := k.client.Decrypt(ctx, &kms.DecryptRequest{Uid: uuid.NewString(),
		Ciphertext: data.Ciphertext, KeyId: data.KeyID, Annotations: data.Annotations})
	if err != nil {
		return nil, err
	}
	return result.Plaintext, nil
}
