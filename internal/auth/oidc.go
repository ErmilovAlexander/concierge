package auth

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"example.com/secret-manager/internal/manager"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const sessionName = "__Host-manager-session"
const flowName = "__Host-manager-login"

type OIDC struct {
	issuer         string
	origin         string
	provider       *oidc.Provider
	verifier       *oidc.IDTokenVerifier
	client         oauth2.Config
	sessionCipher  cipher.AEAD
	shturvalCompat bool
	groupsClaim    string
	AuditReject    func(context.Context, string, error)
}

func (o *OIDC) ConfigureGroups(claim, scope string) error {
	if (claim == "" && scope != "") || len(claim) > 128 || len(scope) > 128 || strings.ContainsAny(claim+scope, " \t\r\n") {
		return errors.New("invalid OIDC groups claim or scope")
	}
	o.groupsClaim = claim
	if scope != "" && !slices.Contains(o.client.Scopes, scope) {
		o.client.Scopes = append(o.client.Scopes, scope)
	}
	return nil
}

func ConnectOIDC(ctx context.Context, issuer, clientID, clientSecret, origin string, shturvalCompat bool) (*OIDC, error) {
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
	if shturvalCompat {
		var metadata struct {
			ChallengeMethods []string `json:"code_challenge_methods_supported"`
		}
		if clientSecret == "" || provider.Claims(&metadata) != nil || !slices.Contains(metadata.ChallengeMethods, "S256") {
			return nil, errors.New("Shturval compatibility requires a confidential client and advertised S256 support")
		}
	}
	sessionCipher, err := newSessionCipher(clientSecret, issuer+"\x00"+clientID+"\x00"+origin)
	if err != nil {
		return nil, err
	}
	return &OIDC{issuer: issuer, origin: origin, provider: provider,
		verifier: provider.Verifier(&oidc.Config{ClientID: clientID}), sessionCipher: sessionCipher, shturvalCompat: shturvalCompat,
		client: oauth2.Config{ClientID: clientID, ClientSecret: clientSecret, Endpoint: provider.Endpoint(),
			RedirectURL: origin + "/auth/callback", Scopes: []string{oidc.ScopeOpenID}}}, nil
}

func (o *OIDC) identity(ctx context.Context, raw string) (manager.Identity, error) {
	token, err := o.verifier.Verify(ctx, raw)
	if err != nil {
		return manager.Identity{}, denied()
	}
	return o.tokenIdentity(token)
}

func (o *OIDC) tokenIdentity(token *oidc.IDToken) (manager.Identity, error) {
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
	identity := manager.Identity{Principal: principal}
	if o.groupsClaim != "" {
		var claims map[string]json.RawMessage
		if token.Claims(&claims) != nil {
			return manager.Identity{}, denied()
		}
		if raw, found := claims[o.groupsClaim]; found {
			var names []string
			if json.Unmarshal(raw, &names) != nil || len(names) > 32 {
				return manager.Identity{}, denied()
			}
			for _, name := range names {
				group, ok := manager.GroupPrincipal(name)
				if !ok {
					return manager.Identity{}, denied()
				}
				if !slices.Contains(identity.Groups, group) {
					identity.Groups = append(identity.Groups, group)
				}
			}
		}
	}
	return identity, nil
}

func (o *OIDC) session(r *http.Request) (manager.Identity, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Origin") != o.origin {
		return manager.Identity{}, status.Error(codes.PermissionDenied, "invalid origin")
	}
	cookie, err := r.Cookie(sessionName)
	if err != nil {
		return manager.Identity{}, denied()
	}
	if o.sessionCipher != nil {
		identity, err := decodeBrowserSession(o.sessionCipher, cookie.Value)
		if o.groupsClaim == "" {
			identity.Groups = nil
		}
		return identity, err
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
	reject := func(w http.ResponseWriter, r *http.Request, message string) {
		if o.AuditReject != nil {
			o.AuditReject(r.Context(), "oidc", denied())
		}
		http.Error(w, message, http.StatusUnauthorized)
	}
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		state, nonce, verifier := randomState(), "", oauth2.GenerateVerifier()
		options := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}
		if !o.shturvalCompat {
			nonce = randomState()
			options = append(options, oidc.Nonce(nonce))
		}
		cookie(w, flowName, strings.Join([]string{state, nonce, verifier}, "."), 300, http.SameSiteLaxMode)
		http.Redirect(w, r, o.client.AuthCodeURL(state, options...), http.StatusFound)
	})
	mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		flow, err := r.Cookie(flowName)
		cookie(w, flowName, "", -1, http.SameSiteLaxMode)
		if err != nil {
			reject(w, r, "OIDC login expired")
			return
		}
		pieces := strings.Split(flow.Value, ".")
		if len(pieces) != 3 || subtle.ConstantTimeCompare([]byte(pieces[0]), []byte(r.URL.Query().Get("state"))) != 1 {
			reject(w, r, "OIDC state mismatch")
			return
		}
		token, err := o.client.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(pieces[2]))
		if err != nil {
			reject(w, r, "OIDC exchange failed")
			return
		}
		session, err := o.loginSession(r.Context(), token, pieces[1])
		if err != nil || session == "" {
			reject(w, r, "OIDC session invalid")
			return
		}
		cookie(w, sessionName, session, 0, http.SameSiteLaxMode)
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

func (o *OIDC) loginSession(ctx context.Context, token *oauth2.Token, nonce string) (string, error) {
	raw, _ := token.Extra("id_token").(string)
	if raw != "" {
		id, err := o.verifier.Verify(ctx, raw)
		if err != nil {
			slog.Warn("OIDC callback rejected", "reason", "ID token verification failed")
			return "", denied()
		}
		if id.Nonce != nonce {
			slog.Warn("OIDC callback rejected", "reason", "ID token nonce mismatch", "nonce_present", id.Nonce != "")
			return "", denied()
		}
		identity, err := o.tokenIdentity(id)
		if err != nil {
			slog.Warn("OIDC callback rejected", "reason", "invalid subject or authorized party")
			return "", err
		}
		if o.sessionCipher != nil {
			return encodeBrowserSession(o.sessionCipher, identity, id.Expiry), nil
		}
		if len(raw) > 3800 {
			slog.Warn("OIDC callback rejected", "reason", "public client ID token exceeds cookie limit")
			return "", denied()
		}
		return raw, nil
	}
	if !o.shturvalCompat || nonce != "" {
		slog.Warn("OIDC callback rejected", "reason", "ID token missing")
		return "", denied()
	}
	// Authn can return a signed access token without an ID token. Only accept
	// one issued to this client and confirm its subject using the issuer's UserInfo.
	access, err := o.verifier.Verify(ctx, token.AccessToken)
	if err != nil {
		slog.Warn("OIDC callback rejected", "reason", "Shturval access token verification failed")
		return "", denied()
	}
	identity, err := o.tokenIdentity(access)
	if err != nil {
		return "", err
	}
	info, err := o.provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil || info.Subject != access.Subject {
		slog.Warn("OIDC callback rejected", "reason", "Shturval UserInfo did not confirm the subject")
		return "", denied()
	}
	expires := access.Expiry
	if !token.Expiry.IsZero() && token.Expiry.Before(expires) {
		expires = token.Expiry
	}
	if !expires.After(time.Now()) {
		return "", denied()
	}
	return encodeBrowserSession(o.sessionCipher, identity, expires), nil
}
