package provider

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"slices"
	"time"

	"example.com/secret-manager/internal/manager"
	"golang.org/x/crypto/ocsp"
)

type cachedCRL struct {
	records []manager.CertificateState
	der     []byte
	until   time.Time
}

type certificateStatusStore interface {
	CertificateStatus(context.Context, [32]byte, string) (manager.CertificateState, error)
	RevokedCertificates(context.Context, [32]byte) ([]manager.CertificateState, error)
	NextCRLNumber(context.Context) (int64, error)
}

func (i *Issuer) crlHandler(store certificateStatusStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		der, err := i.crl(r.Context(), store)
		if err != nil {
			http.Error(w, "revocation list unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(der)
	}
}

func (i *Issuer) crl(ctx context.Context, store certificateStatusStore) ([]byte, error) {
	i.crlMu.Lock()
	defer i.crlMu.Unlock()
	now := time.Now().UTC().Truncate(time.Second)
	if now.Before(i.cert.NotBefore) || !now.Before(i.cert.NotAfter) {
		return nil, errors.New("issuer is outside its lifetime")
	}
	records, err := store.RevokedCertificates(ctx, i.fingerprint())
	if err != nil {
		return nil, err
	}
	if now.Before(i.crlCache.until) && slices.EqualFunc(records, i.crlCache.records, func(a, b manager.CertificateState) bool {
		return a.Serial == b.Serial && a.RevokedAt.Equal(*b.RevokedAt)
	}) {
		return i.crlCache.der, nil
	}
	number, err := store.NextCRLNumber(ctx)
	if err != nil {
		return nil, err
	}
	until := now.Add(5 * time.Minute)
	if i.cert.NotAfter.Before(until) {
		until = i.cert.NotAfter
	}
	entries := make([]x509.RevocationListEntry, 0, len(records))
	for _, record := range records {
		serial, ok := new(big.Int).SetString(record.Serial, 16)
		if !ok || record.RevokedAt == nil {
			return nil, errors.New("invalid stored revocation")
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: *record.RevokedAt})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: now, NextUpdate: until, RevokedCertificateEntries: entries,
	}, i.cert, i.key)
	if err != nil {
		return nil, err
	}
	i.crlCache = cachedCRL{records: records, der: der, until: until}
	return der, nil
}

func (i *Issuer) matchesOCSPIssuer(req *ocsp.Request) bool {
	if !req.HashAlgorithm.Available() {
		return false
	}
	var key struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if extra, err := asn1.Unmarshal(i.cert.RawSubjectPublicKeyInfo, &key); err != nil || len(extra) != 0 {
		return false
	}
	hash := req.HashAlgorithm.New()
	_, _ = hash.Write(i.cert.RawSubject)
	nameMatches := subtle.ConstantTimeCompare(req.IssuerNameHash, hash.Sum(nil))
	hash.Reset()
	_, _ = hash.Write(key.PublicKey.RightAlign())
	return nameMatches&subtle.ConstantTimeCompare(req.IssuerKeyHash, hash.Sum(nil)) == 1
}

func (i *Issuer) ocspHandler(store certificateStatusStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ocsp-response")
		const maxRequest = 4096
		var data []byte
		var err error
		if r.Method == http.MethodGet {
			encoded := r.PathValue("request")
			if len(encoded) > base64.StdEncoding.EncodedLen(maxRequest) {
				_, _ = w.Write(ocsp.MalformedRequestErrorResponse)
				return
			}
			data, err = base64.StdEncoding.Strict().DecodeString(encoded)
		} else {
			data, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
		}
		if err != nil {
			_, _ = w.Write(ocsp.MalformedRequestErrorResponse)
			return
		}
		req, err := ocsp.ParseRequest(data)
		if err != nil || req.SerialNumber == nil || req.SerialNumber.Sign() <= 0 || req.SerialNumber.BitLen() > 159 {
			_, _ = w.Write(ocsp.MalformedRequestErrorResponse)
			return
		}
		if !i.matchesOCSPIssuer(req) {
			_, _ = w.Write(ocsp.UnauthorizedErrorResponse)
			return
		}
		der, err := i.ocspResponse(r.Context(), store, req)
		if err != nil {
			_, _ = w.Write(ocsp.TryLaterErrorResponse)
			return
		}
		_, _ = w.Write(der)
	}
}

func (i *Issuer) ocspResponse(ctx context.Context, store certificateStatusStore, request *ocsp.Request) ([]byte, error) {
	now := time.Now().UTC().Truncate(time.Second)
	if now.Before(i.cert.NotBefore) || !now.Before(i.cert.NotAfter) {
		return nil, errors.New("issuer is outside its lifetime")
	}
	state, err := store.CertificateStatus(ctx, i.fingerprint(), request.SerialNumber.Text(16))
	if err != nil {
		return nil, err
	}
	response := ocsp.Response{IssuerHash: request.HashAlgorithm, SerialNumber: request.SerialNumber,
		Status: ocsp.Unknown, ThisUpdate: now, NextUpdate: now.Add(time.Minute)}
	if i.cert.NotAfter.Before(response.NextUpdate) {
		response.NextUpdate = i.cert.NotAfter
	}
	if state.Serial != "" && now.Before(state.ExpiresAt) {
		response.Status = ocsp.Good
		if state.RevokedAt != nil {
			response.Status, response.RevokedAt = ocsp.Revoked, *state.RevokedAt
		}
		if state.ExpiresAt.Before(response.NextUpdate) {
			response.NextUpdate = state.ExpiresAt
		}
	}
	return ocsp.CreateResponse(i.cert, i.cert, response, i.key)
}
