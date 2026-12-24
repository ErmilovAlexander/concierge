package provider

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestSSHCertificateIsBoundToConfiguredPrincipal(t *testing.T) {
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	clientPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.NewPublicKey(clientPublic)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &SSHIssuer{signer: ca, principal: "app"}
	result, err := issuer.issue(string(ssh.MarshalAuthorizedKey(client)), "fixture", 60)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(result.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	certificate, ok := parsed.(*ssh.Certificate)
	if !ok || certificate.CertType != ssh.UserCert || certificate.KeyId != "fixture" || len(certificate.Extensions) != 0 {
		t.Fatal("unexpected SSH user certificate")
	}
	checker := ssh.CertChecker{}
	if err := checker.CheckCert("app", certificate); err != nil {
		t.Fatal(err)
	}
	if checker.CheckCert("root", certificate) == nil || string(certificate.SignatureKey.Marshal()) != string(ca.PublicKey().Marshal()) {
		t.Fatal("unexpected SSH principal or issuer")
	}
}
