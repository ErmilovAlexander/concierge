package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"example.com/secret-manager/internal/manager"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

type ansibleOptions struct {
	mode, secret, user, principal, domain, project string
	ttl, timeout                                   time.Duration
	playbookArgs                                   []string
}

func parseAnsible(args []string) (ansibleOptions, error) {
	var o ansibleOptions
	flags := flag.NewFlagSet("ansible", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.mode, "mode", "kv", "")
	flags.StringVar(&o.secret, "secret", "", "")
	flags.StringVar(&o.user, "user", "", "")
	flags.StringVar(&o.principal, "principal", "", "")
	flags.StringVar(&o.domain, "domain", "", "")
	flags.DurationVar(&o.ttl, "ttl", 15*time.Minute, "")
	flags.DurationVar(&o.timeout, "timeout", 10*time.Minute, "")
	if flags.Parse(args) != nil || flags.NArg() < 3 || flags.Arg(1) != "--" {
		return o, errors.New("usage: conciergectl ansible [options] <project UUID> -- <ansible-playbook arguments>")
	}
	id, err := uuid.Parse(flags.Arg(0))
	if err != nil || id == uuid.Nil || o.timeout <= 0 || o.timeout > 24*time.Hour {
		return o, errors.New("invalid project UUID or playbook timeout")
	}
	o.project, o.playbookArgs = id.String(), flags.Args()[2:]
	switch o.mode {
	case "kv":
		if !manager.ValidName(o.secret) || o.user != "" || o.principal != "" || o.domain != "" {
			return o, errors.New("KV mode requires --secret with a KV entry containing the login")
		}
	case "ldap":
		if o.ttl < time.Minute || o.ttl > 15*time.Minute || o.ttl%time.Second != 0 ||
			o.secret != "" || o.user != "" || o.principal != "" {
			return o, errors.New("LDAP mode requires a TTL between 60 and 900 whole seconds")
		}
		if o.domain != "" {
			for _, label := range strings.Split(o.domain, ".") {
				if !manager.ValidName(label) {
					return o, errors.New("invalid LDAP login domain")
				}
			}
		}
	case "ssh-cert":
		if o.ttl < time.Minute || o.ttl > time.Hour || o.ttl%time.Second != 0 ||
			!validSSHLogin(o.user) || o.secret != "" || o.domain != "" {
			return o, errors.New("SSH certificate mode requires --user and a TTL between 60 and 3600 whole seconds")
		}
		if o.principal == "" {
			o.principal = o.user
		}
	default:
		return o, errors.New("mode must be kv, ldap, or ssh-cert")
	}
	return o, nil
}

func validSSHLogin(user string) bool {
	return user != "" && len(user) <= 256 && user[0] != '-' &&
		!strings.ContainsFunc(user, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

func runAnsible(ctx context.Context, args []string, input io.Reader, stdout, stderr io.Writer) error {
	options, err := parseAnsible(args)
	if err != nil {
		return err
	}
	binary, err := exec.LookPath("ansible-playbook")
	if err != nil {
		return errors.New("ansible-playbook must be installed on the controller")
	}
	client, err := newAPI(ctx, true)
	if err != nil {
		return err
	}
	defer client.close()
	return withAnsibleCredentials(ctx, client, options, func(playCtx context.Context, varsFile string) error {
		arguments := append(append([]string(nil), options.playbookArgs...), "--extra-vars", "@"+varsFile)
		cmd := exec.CommandContext(playCtx, binary, arguments...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = input, stdout, stderr
		for _, variable := range os.Environ() {
			if !strings.HasPrefix(variable, "CONCIERGE_") && !strings.HasPrefix(variable, "ANSIBLE_HOST_KEY_CHECKING=") &&
				!strings.HasPrefix(variable, "ANSIBLE_SSH_ARGS=") {
				cmd.Env = append(cmd.Env, variable)
			}
		}
		cmd.Env = append(cmd.Env, "ANSIBLE_HOST_KEY_CHECKING=True", "ANSIBLE_SSH_ARGS=-o ControlMaster=no -o ControlPersist=no")
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		cmd.WaitDelay = 5 * time.Second
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("ansible-playbook failed: %w", err)
		}
		return nil
	})
}

type ansibleCredentials struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	PrivateKey string `json:"privateKey"`
}

func withAnsibleCredentials(ctx context.Context, client *apiClient, options ansibleOptions, play func(context.Context, string) error) (err error) {
	root := os.Getenv("CONCIERGE_RUNTIME_DIR")
	if root == "" && runtime.GOOS == "linux" {
		if info, statErr := os.Stat("/dev/shm"); statErr == nil && info.IsDir() {
			root = "/dev/shm"
		}
	}
	if root != "" && !filepath.IsAbs(root) {
		return errors.New("CONCIERGE_RUNTIME_DIR must be an absolute path")
	}
	dir, err := os.MkdirTemp(root, "concierge-ansible-")
	if err != nil {
		return errors.New("could not create Ansible credential directory")
	}
	defer func() {
		if cleanupErr := os.RemoveAll(dir); cleanupErr != nil {
			err = errors.Join(err, errors.New("could not clean up temporary Ansible credentials"))
		}
	}()
	deadline := time.Now().Add(options.timeout)
	vars := map[string]string{}
	switch options.mode {
	case "kv":
		credentials, expiry, err := client.staticSSH(ctx, options)
		if err != nil {
			return err
		}
		if !expiry.IsZero() {
			deadline = expiryDeadline(deadline, expiry)
		}
		vars["ansible_user"] = credentials.Username
		if credentials.Password != "" {
			vars["ansible_password"] = credentials.Password
		}
		if credentials.PrivateKey != "" {
			if _, err := ssh.ParsePrivateKey([]byte(credentials.PrivateKey)); err != nil {
				return errors.New("KV privateKey must be an unencrypted SSH private key")
			}
			keyFile := filepath.Join(dir, "identity")
			if err := os.WriteFile(keyFile, []byte(credentials.PrivateKey), 0600); err != nil {
				return errors.New("could not write temporary SSH identity")
			}
			vars["ansible_ssh_private_key_file"] = keyFile
		}
	case "ldap":
		route := project(options.project) + "/ldap/leases"
		payload, requestErr := client.request(ctx, http.MethodPost, route, ttlBody(options.ttl))
		if requestErr != nil {
			return requestErr
		}
		var lease struct {
			ansibleCredentials
			ID        uuid.UUID
			ExpiresAt time.Time
		}
		decodeErr := json.Unmarshal(payload, &lease)
		clear(payload)
		if lease.ID != uuid.Nil {
			defer func() {
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
				defer cancel()
				if _, revokeErr := client.request(cleanup, http.MethodDelete, route+"/"+lease.ID.String(), nil); revokeErr != nil {
					err = errors.Join(err, fmt.Errorf("LDAP lease revocation failed, expiration remains active: %w", revokeErr))
				}
			}()
		}
		if decodeErr != nil || lease.ID == uuid.Nil || !validSSHLogin(lease.Username) || lease.Password == "" || lease.ExpiresAt.IsZero() {
			return errors.New("invalid LDAP lease response")
		}
		if options.domain != "" {
			lease.Username += "@" + options.domain
		}
		vars["ansible_user"], vars["ansible_password"] = lease.Username, lease.Password
		deadline = expiryDeadline(deadline, lease.ExpiresAt)
	case "ssh-cert":
		keyFile, expiry, err := client.certifiedSSH(ctx, options, dir)
		if err != nil {
			return err
		}
		vars["ansible_user"], vars["ansible_ssh_private_key_file"] = options.user, keyFile
		deadline = expiryDeadline(deadline, expiry)
	}
	if !deadline.After(time.Now()) {
		return errors.New("SSH credentials have insufficient remaining lifetime")
	}
	varsFile := filepath.Join(dir, "credentials.yml")
	var raw bytes.Buffer
	for _, name := range []string{"ansible_user", "ansible_password", "ansible_ssh_private_key_file"} {
		if value, ok := vars[name]; ok {
			// JSON string quoting is valid YAML double quoting. Keep values literal in Ansible.
			quoted, _ := json.Marshal(value)
			fmt.Fprintf(&raw, "%s: !unsafe %s\n", name, quoted)
			clear(quoted)
		}
	}
	defer clear(raw.Bytes())
	if os.WriteFile(varsFile, raw.Bytes(), 0600) != nil {
		return errors.New("could not write temporary Ansible variables")
	}
	playCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	return play(playCtx, varsFile)
}

func ttlBody(ttl time.Duration) []byte {
	return fmt.Appendf(nil, `{"ttlSeconds":%d}`, int(ttl/time.Second))
}

func expiryDeadline(deadline, expiry time.Time) time.Time {
	if earlier := expiry.Add(-5 * time.Second); earlier.Before(deadline) {
		return earlier
	}
	return deadline
}

func (c *apiClient) staticSSH(ctx context.Context, o ansibleOptions) (ansibleCredentials, time.Time, error) {
	payload, err := c.request(ctx, http.MethodGet, resource([]string{o.project, o.secret})+"/value", nil)
	if err != nil {
		return ansibleCredentials{}, time.Time{}, err
	}
	defer clear(payload)
	var result struct {
		Value   []byte
		Version struct{ ExpiresAt time.Time }
	}
	var credentials ansibleCredentials
	err = json.Unmarshal(payload, &result)
	defer clear(result.Value)
	if err != nil || json.Unmarshal(result.Value, &credentials) != nil || !validSSHLogin(credentials.Username) ||
		(credentials.Password == "" && credentials.PrivateKey == "") {
		return ansibleCredentials{}, time.Time{}, errors.New("KV value must contain username and password or privateKey")
	}
	return credentials, result.Version.ExpiresAt, nil
}

func (c *apiClient) certifiedSSH(ctx context.Context, o ansibleOptions, dir string) (string, time.Time, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", time.Time{}, err
	}
	defer clear(private)
	sshKey, err := ssh.NewPublicKey(public)
	if err != nil {
		return "", time.Time{}, err
	}
	body, err := json.Marshal(struct {
		PublicKey  string `json:"publicKey"`
		TTLSeconds int    `json:"ttlSeconds"`
	}{string(ssh.MarshalAuthorizedKey(sshKey)), int(o.ttl / time.Second)})
	if err != nil {
		return "", time.Time{}, err
	}
	payload, err := c.request(ctx, http.MethodPost, project(o.project)+"/ssh/sign", body)
	if err != nil {
		return "", time.Time{}, err
	}
	var result struct{ Certificate string }
	if json.Unmarshal(payload, &result) != nil {
		return "", time.Time{}, errors.New("invalid SSH certificate response")
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(result.Certificate))
	cert, ok := key.(*ssh.Certificate)
	checker := ssh.CertChecker{}
	if err != nil || !ok || len(bytes.TrimSpace(rest)) != 0 || cert.CertType != ssh.UserCert ||
		!bytes.Equal(cert.Key.Marshal(), sshKey.Marshal()) || checker.CheckCert(o.principal, cert) != nil ||
		cert.ValidBefore > uint64(time.Now().Add(o.ttl+time.Minute).Unix()) {
		return "", time.Time{}, errors.New("SSH certificate does not match the requested key, principal or TTL")
	}
	pemKey, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return "", time.Time{}, err
	}
	defer clear(pemKey.Bytes)
	encoded := pem.EncodeToMemory(pemKey)
	defer clear(encoded)
	keyFile := filepath.Join(dir, "identity")
	if os.WriteFile(keyFile, encoded, 0600) != nil || os.WriteFile(keyFile+"-cert.pub", []byte(result.Certificate), 0600) != nil {
		return "", time.Time{}, errors.New("could not write temporary SSH identity and certificate")
	}
	return keyFile, time.Unix(int64(cert.ValidBefore), 0), nil
}
