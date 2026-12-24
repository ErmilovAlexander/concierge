package provider

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Issuer struct {
	cert             *x509.Certificate
	chain            []byte
	key              crypto.Signer
	revocationOrigin string
	crlMu            sync.Mutex
	crlCache         cachedCRL
}

func (i *Issuer) fingerprint() [32]byte { return sha256.Sum256(i.cert.Raw) }

func (i *Issuer) SetRevocationOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("PKI revocation requires an HTTPS origin")
	}
	if i.cert.KeyUsage&x509.KeyUsageCRLSign == 0 || len(i.cert.SubjectKeyId) == 0 {
		return errors.New("PKI revocation requires a CA with cRLSign and a subject key identifier")
	}
	switch i.key.Public().(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
	default:
		return errors.New("OCSP requires an RSA or ECDSA issuer")
	}
	i.revocationOrigin = origin
	return nil
}

func LoadIssuer(certFile, keyFile string) (*Issuer, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, errors.New("certificate issuer key pair is unavailable")
	}
	cert := pair.Leaf
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok || cert == nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("configured issuer must be a certificate-signing CA")
	}
	var chain bytes.Buffer
	for _, entry := range pair.Certificate {
		_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: entry})
	}
	return &Issuer{cert: cert, chain: chain.Bytes(), key: key}, nil
}

type certificateResponse struct {
	Certificate string    `json:"certificate"`
	CA          string    `json:"ca"`
	Serial      string    `json:"serial"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

func (i *Issuer) issue(request string, ttl int, project, principal string) (certificateResponse, error) {
	if ttl < 60 || ttl > 3600 {
		return certificateResponse{}, status.Error(codes.InvalidArgument, "TTL must be between 60 and 3600 seconds")
	}
	block, remaining := pem.Decode([]byte(request))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(remaining)) != 0 {
		return certificateResponse{}, status.Error(codes.InvalidArgument, "submit a single PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return certificateResponse{}, status.Error(codes.InvalidArgument, "certificate request signature is invalid")
	}
	switch key := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 || key.N.BitLen() > 4096 {
			return certificateResponse{}, status.Error(codes.InvalidArgument, "RSA public key must have 2048 to 4096 bits")
		}
	case *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return certificateResponse{}, status.Error(codes.InvalidArgument, "unsupported public key")
	}
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(time.Duration(ttl) * time.Second)
	if now.Before(i.cert.NotBefore) || expiry.After(i.cert.NotAfter) {
		return certificateResponse{}, status.Error(codes.FailedPrecondition, "issuer cannot cover the requested lifetime")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return certificateResponse{}, status.Error(codes.Internal, "serial allocation failed")
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	boundIdentity := &url.URL{Scheme: "urn", Opaque: "concierge:" + project + ":" + url.PathEscape(principal)}
	leaf := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Concierge client " + project},
		NotBefore: now, NotAfter: expiry, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{boundIdentity},
	}
	if i.revocationOrigin != "" {
		leaf.CRLDistributionPoints = []string{i.revocationOrigin + "/v1/pki/crl"}
		leaf.OCSPServer = []string{i.revocationOrigin + "/v1/pki/ocsp"}
	}
	// Authorization controls the certificate identity. The CSR only supplies a public key.
	der, err := x509.CreateCertificate(rand.Reader, leaf, i.cert, csr.PublicKey, i.key)
	if err != nil {
		return certificateResponse{}, status.Error(codes.Internal, "certificate signing failed")
	}
	return certificateResponse{Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CA: string(i.chain), Serial: serial.Text(16), ExpiresAt: expiry}, nil
}
