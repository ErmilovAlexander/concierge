package provider

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"example.com/secret-manager/internal/manager"
	"golang.org/x/crypto/ocsp"
)

type pkiStatusFixture struct {
	certificate manager.CertificateState
	crlNumber   int64
}

func (s *pkiStatusFixture) CertificateStatus(context.Context, [32]byte, string) (manager.CertificateState, error) {
	return s.certificate, nil
}

func (s *pkiStatusFixture) RevokedCertificates(context.Context, [32]byte) ([]manager.CertificateState, error) {
	if s.certificate.RevokedAt == nil {
		return nil, nil
	}
	return []manager.CertificateState{s.certificate}, nil
}

func (s *pkiStatusFixture) NextCRLNumber(context.Context) (int64, error) {
	s.crlNumber++
	return s.crlNumber, nil
}

func TestPKIStatusAfterRevocation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &Issuer{cert: ca, key: signer}
	if err := issuer.SetRevocationOrigin("https://pki.example.invalid"); err != nil {
		t.Fatal(err)
	}
	request, err := ocsp.CreateRequest(&x509.Certificate{SerialNumber: big.NewInt(42)}, ca, nil)
	if err != nil {
		t.Fatal(err)
	}
	store := &pkiStatusFixture{certificate: manager.CertificateState{Serial: "2a", ExpiresAt: now.Add(30 * time.Minute)}}
	checkOCSP := func(want int) {
		t.Helper()
		w := httptest.NewRecorder()
		issuer.ocspHandler(store)(w, httptest.NewRequest(http.MethodPost, "/v1/pki/ocsp", bytes.NewReader(request)))
		response, err := ocsp.ParseResponse(w.Body.Bytes(), ca)
		if err != nil || response.Status != want || w.Header().Get("Content-Type") != "application/ocsp-response" {
			t.Fatalf("signed OCSP status %d: %v", want, err)
		}
	}
	checkOCSP(ocsp.Good)
	before, err := issuer.crl(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	store.certificate.RevokedAt = &now
	checkOCSP(ocsp.Revoked)
	after, err := issuer.crl(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	list, err := x509.ParseRevocationList(after)
	if err != nil || list.CheckSignatureFrom(ca) != nil || len(list.RevokedCertificateEntries) != 1 ||
		list.RevokedCertificateEntries[0].SerialNumber.Int64() != 42 || bytes.Equal(before, after) {
		t.Fatalf("signed CRL does not include revoked certificate: %v", err)
	}
	store.certificate = manager.CertificateState{}
	checkOCSP(ocsp.Unknown)
}
