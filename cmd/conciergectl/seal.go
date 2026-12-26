package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"

	"example.com/secret-manager/internal/seal"
)

func sealTransition(args []string) ([]byte, error) {
	if len(args) < 3 || len(args) > 17 || args[0] != "--confirm" {
		return nil, errors.New("usage: conciergectl enable-auto-unseal --confirm <share-file> <share-file> [...]")
	}
	request := struct {
		Shares  [][]byte `json:"shares"`
		Confirm bool     `json:"confirm"`
	}{Confirm: true}
	defer func() {
		for _, share := range request.Shares {
			clear(share)
		}
	}()
	for _, path := range args[1:] {
		file, err := os.Open(path)
		if err != nil {
			return nil, errors.New("could not open a Shamir share file")
		}
		raw, err := io.ReadAll(io.LimitReader(file, 256))
		_ = file.Close()
		share := make([]byte, seal.KeySize+1)
		encoded := bytes.TrimSpace(raw)
		if err != nil || len(raw) >= 256 || len(encoded) != base64.StdEncoding.EncodedLen(len(share)) {
			clear(raw)
			return nil, errors.New("expected a base64 Shamir share file")
		}
		n, decodeErr := base64.StdEncoding.Strict().Decode(share, encoded)
		clear(raw)
		if err != nil || decodeErr != nil || n != seal.KeySize+1 {
			clear(share)
			return nil, errors.New("expected a base64 Shamir share file")
		}
		request.Shares = append(request.Shares, share)
	}
	return json.Marshal(request)
}
