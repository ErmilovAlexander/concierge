package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"example.com/secret-manager/internal/manager"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const sessionName = "__Host-manager-session"
const flowName = "__Host-manager-login"

type OIDC struct {
	issuer   string
	origin   string
	verifier *oidc.IDTokenVerifier
	client   oauth2.Config
}

func ConnectOIDC(ctx context.Context, issuer, clientID, clientSecret, origin string) (*OIDC, error) {
	for _, raw := range []string{issuer, origin} {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return nil, errors.New("OIDC issuer and external origin must use HTTPS")
		}
		if raw == origin && u.Path != "" {
			return nil, errors.New("external origin must omit path and trailing slash")
		}
	}
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}
	return &OIDC{issuer: issuer, origin: origin, verifier: provider.Verifier(&oidc.Config{ClientID: clientID}),
		client: oauth2.Config{ClientID: clientID, ClientSecret: clientSecret, Endpoint: provider.Endpoint(),
			RedirectURL: origin + "/auth/callback", Scopes: []string{oidc.ScopeOpenID}}}, nil
}

func (o *OIDC) identity(ctx context.Context, raw string) (manager.Identity, error) {
	token, err := o.verifier.Verify(ctx, raw)
	if err != nil {
		return manager.Identity{}, denied()
	}
	if len(token.Audience) > 1 {
		var extra struct {
			AuthorizedParty string `json:"azp"`
		}
		if token.Claims(&extra) != nil || extra.AuthorizedParty != o.client.ClientID {
			return manager.Identity{}, denied()
		}
	}
	principal := "oidc:" + token.Subject
	if !manager.ValidPrincipal(principal) {
		return manager.Identity{}, denied()
	}
	return manager.Identity{Principal: principal}, nil
}

func (o *OIDC) session(r *http.Request) (manager.Identity, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Origin") != o.origin {
		return manager.Identity{}, status.Error(codes.PermissionDenied, "invalid origin")
	}
	cookie, err := r.Cookie(sessionName)
	if err != nil {
		return manager.Identity{}, denied()
	}
	return o.identity(r.Context(), cookie.Value)
}

func randomState() string {
	bytes := make([]byte, 32)
	rand.Read(bytes)
	return base64.RawURLEncoding.EncodeToString(bytes)
}

func cookie(w http.ResponseWriter, name, value string, maxAge int, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true,
		SameSite: sameSite, MaxAge: maxAge})
}

func (o *OIDC) Routes(mux *http.ServeMux, isAdmin func(manager.Identity) bool) {
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		state, nonce, verifier := randomState(), randomState(), oauth2.GenerateVerifier()
		cookie(w, flowName, strings.Join([]string{state, nonce, verifier}, "."), 300, http.SameSiteLaxMode)
		http.Redirect(w, r, o.client.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
	})
	mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		flow, err := r.Cookie(flowName)
		cookie(w, flowName, "", -1, http.SameSiteLaxMode)
		if err != nil {
			http.Error(w, "OIDC login expired", http.StatusUnauthorized)
			return
		}
		pieces := strings.Split(flow.Value, ".")
		if len(pieces) != 3 || subtle.ConstantTimeCompare([]byte(pieces[0]), []byte(r.URL.Query().Get("state"))) != 1 {
			http.Error(w, "OIDC state mismatch", http.StatusUnauthorized)
			return
		}
		token, err := o.client.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(pieces[2]))
		if err != nil {
			http.Error(w, "OIDC exchange failed", http.StatusUnauthorized)
			return
		}
		raw, _ := token.Extra("id_token").(string)
		id, err := o.verifier.Verify(r.Context(), raw)
		if err != nil || id.Nonce != pieces[1] || len(raw) > 3800 {
			http.Error(w, "OIDC session invalid", http.StatusUnauthorized)
			return
		}
		if _, err := o.identity(r.Context(), raw); err != nil {
			http.Error(w, "OIDC session invalid", http.StatusUnauthorized)
			return
		}
		cookie(w, sessionName, raw, 0, http.SameSiteLaxMode)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /auth/me", func(w http.ResponseWriter, r *http.Request) {
		user, err := o.session(r)
		if err != nil {
			http.Error(w, "Sign in required", http.StatusUnauthorized)
			return
		}
		admin := "false"
		if isAdmin(user) {
			admin = "true"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"admin\":" + admin + "}"))
	})
	mux.HandleFunc("POST /auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != o.origin {
			http.Error(w, "Invalid origin", http.StatusForbidden)
			return
		}
		cookie(w, sessionName, "", -1, http.SameSiteLaxMode)
		w.WriteHeader(http.StatusNoContent)
	})
}
