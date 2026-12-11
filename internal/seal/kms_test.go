package seal

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"google.golang.org/grpc"
	kms "k8s.io/kms/apis/v2"
)

type testKMS struct {
	statusID string
	key      []byte
}

func (f testKMS) Status(context.Context, *kms.StatusRequest, ...grpc.CallOption) (*kms.StatusResponse, error) {
	return &kms.StatusResponse{Version: "v2", Healthz: "ok", KeyId: f.statusID}, nil
}

func (f testKMS) Encrypt(_ context.Context, req *kms.EncryptRequest, _ ...grpc.CallOption) (*kms.EncryptResponse, error) {
	if req.Uid == "" || !bytes.Equal(req.Plaintext, f.key) {
		return nil, fmt.Errorf("invalid Encrypt request")
	}
	return &kms.EncryptResponse{Ciphertext: []byte("fixture-wrapping"), KeyId: "provider-key",
		Annotations: map[string][]byte{"fixture.example.org": []byte("metadata")}}, nil
}

func (f testKMS) Decrypt(_ context.Context, req *kms.DecryptRequest, _ ...grpc.CallOption) (*kms.DecryptResponse, error) {
	if req.Uid == "" || req.KeyId != "provider-key" || string(req.Ciphertext) != "fixture-wrapping" ||
		string(req.Annotations["fixture.example.org"]) != "metadata" {
		return nil, fmt.Errorf("invalid Decrypt request")
	}
	return &kms.DecryptResponse{Plaintext: bytes.Clone(f.key)}, nil
}

func TestKMSv2RoundTrip(t *testing.T) {
	key := RandomKey()
	fixture := testKMS{statusID: "provider-key", key: key}
	client := &KMSv2{client: fixture}
	envelope, err := client.Wrap(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Unwrap(context.Background(), envelope)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("recovery failed: %v", err)
	}
	fixture.statusID = "changed"
	client.client = fixture
	if _, err := client.Wrap(context.Background(), key); err == nil {
		t.Fatal("accepted Encrypt response with an inconsistent key ID")
	}
}
