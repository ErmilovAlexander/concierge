package provider

import (
	"context"
	"encoding/base64"
	"net/http"

	"example.com/secret-manager/internal/manager"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func transitRoutes(prefix string, handle func(string, http.HandlerFunc), service *manager.Manager,
	identity func(*http.Request) (context.Context, string, error), reply func(http.ResponseWriter, any, error),
) {
	key := func(operation string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			ctx, project, err := identity(r)
			if err != nil {
				reply(w, nil, err)
				return
			}
			if operation != "read" && r.ContentLength != 0 {
				var input struct {
					Type string `json:"type"`
				}
				if err := readBody(w, r, &input); err != nil {
					reply(w, nil, err)
					return
				}
				if input.Type != "" && (operation != "create" || input.Type != "aes256-gcm96") {
					reply(w, nil, status.Error(codes.InvalidArgument, "unsupported transit key options"))
					return
				}
			}
			result, err := service.TransitKey(ctx, project, r.PathValue("name"), operation)
			reply(w, result, err)
		}
	}
	crypt := func(encrypt bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			ctx, project, err := identity(r)
			if err != nil {
				reply(w, nil, err)
				return
			}
			result, err := transitCrypt(w, r, service, ctx, project, encrypt)
			reply(w, result, err)
		}
	}
	handle("GET "+prefix+"/keys/{name}", key("read"))
	for _, method := range []string{"POST ", "PUT "} {
		handle(method+prefix+"/keys/{name}", key("create"))
		handle(method+prefix+"/keys/{name}/rotate", key("rotate"))
		handle(method+prefix+"/encrypt/{name}", crypt(true))
		handle(method+prefix+"/decrypt/{name}", crypt(false))
	}
}

func transitCrypt(w http.ResponseWriter, r *http.Request, service *manager.Manager, ctx context.Context, project string, encrypt bool) (map[string]any, error) {
	const limit = 192 << 10
	name := r.PathValue("name")
	if encrypt {
		var input struct {
			Plaintext *string `json:"plaintext"`
			Version   int64   `json:"key_version"`
		}
		if err := readJSON(w, r, &input, limit); err != nil {
			return nil, err
		}
		if input.Plaintext == nil || len(*input.Plaintext) > base64.StdEncoding.EncodedLen(manager.MaxTransitSize) {
			return nil, status.Error(codes.InvalidArgument, "base64 plaintext is required")
		}
		plaintext, err := base64.StdEncoding.Strict().DecodeString(*input.Plaintext)
		defer clear(plaintext)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid base64 plaintext")
		}
		ciphertext, err := service.TransitEncrypt(ctx, project, name, plaintext, input.Version)
		return map[string]any{"ciphertext": ciphertext}, err
	}
	var input struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := readJSON(w, r, &input, limit); err != nil {
		return nil, err
	}
	plaintext, err := service.TransitDecrypt(ctx, project, name, input.Ciphertext)
	defer clear(plaintext)
	return map[string]any{"plaintext": base64.StdEncoding.EncodeToString(plaintext)}, err
}
