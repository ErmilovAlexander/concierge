package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"example.com/secret-manager/internal/manager"
)

const usage = `Usage: conciergectl <command>
  status | projects
  list [--after-name name] <project>
  versions [--before-version number] <project> <name>
  get <project> <name> [version]
  put [--ttl duration] [--if-version number] <project> <name>
  suspend <project> | resume <project>
  audit [--page-token token] [--action name] [project]
  group <name>

Set CONCIERGE_ORIGIN to an HTTPS origin. Authenticated commands use CONCIERGE_TOKEN_FILE.
Set CONCIERGE_CA to a local PEM certificate bundle for private CAs. put reads stdin.
`

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, input io.Reader, output io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		_, err := io.WriteString(output, usage)
		return err
	}
	command, args := args[0], args[1:]
	if command == "group" && len(args) == 1 {
		principal, ok := manager.GroupPrincipal(args[0])
		if !ok {
			return errors.New("invalid OIDC group name")
		}
		_, err := fmt.Fprintln(output, principal)
		return err
	}
	method, route, body, err := prepare(command, args, input)
	if err != nil {
		return err
	}
	client, host, token, err := connection(command != "status")
	if err != nil {
		return err
	}
	request, err := http.NewRequest(method, host+route, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid API request")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("API request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("API returned HTTP %d", response.StatusCode)
	}
	const limit = 8 << 20
	payload, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(payload) > limit {
		return errors.New("could not read API response")
	}
	if command == "get" {
		var secret struct {
			Value []byte `json:"value"`
		}
		if json.Unmarshal(payload, &secret) != nil {
			return errors.New("invalid secret response")
		}
		_, err = output.Write(secret.Value)
		return err
	}
	var formatted bytes.Buffer
	if err = json.Indent(&formatted, payload, "", "  "); err != nil {
		return errors.New("invalid JSON response")
	}
	_, err = fmt.Fprintln(output, formatted.String())
	return err
}

func prepare(command string, args []string, input io.Reader) (method, route string, body []byte, err error) {
	if command == "put" {
		flags := flag.NewFlagSet(command, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		ttl := flags.Duration("ttl", 0, "validity duration")
		expected := flags.Uint64("if-version", 0, "required current version, or zero to create")
		if err := flags.Parse(args); err != nil || flags.NArg() != 2 || *ttl < 0 || *ttl > 31*24*time.Hour || *ttl%time.Second != 0 {
			return "", "", nil, errors.New("usage: conciergectl put [--ttl duration (whole seconds, max 31 days)] [--if-version number] <project> <name>")
		}
		value, err := io.ReadAll(io.LimitReader(input, manager.MaxSecretSize+1))
		if err != nil || len(value) > manager.MaxSecretSize {
			return "", "", nil, errors.New("could not read secret or maximum secret size exceeded")
		}
		body, err := json.Marshal(struct {
			Value           []byte `json:"value"`
			ExpectedVersion uint64 `json:"expectedVersion,string"`
			TTLSeconds      uint32 `json:"ttlSeconds"`
		}{value, *expected, uint32(*ttl / time.Second)})
		return http.MethodPut, resource(flags.Args()) + "/value", body, err
	}
	method = http.MethodGet
	switch command {
	case "status":
		if len(args) == 0 {
			return method, "/v1/system", nil, nil
		}
	case "projects":
		if len(args) == 0 {
			return method, "/v1/projects", nil, nil
		}
	case "list", "versions", "audit":
		route, err := browse(command, args)
		return method, route, nil, err
	case "get":
		if len(args) == 2 {
			return method, resource(args) + "/value", nil, nil
		}
		if len(args) == 3 {
			version, err := strconv.ParseUint(args[2], 10, 64)
			if err == nil && version > 0 {
				return method, resource(args[:2]) + "/value?version=" + strconv.FormatUint(version, 10), nil, nil
			}
		}
	case "suspend", "resume":
		if len(args) == 1 {
			body, err := json.Marshal(map[string]bool{"suspended": command == "suspend"})
			return http.MethodPut, project(args[0]) + "/suspension", body, err
		}
	}
	return "", "", nil, errors.New("invalid command or arguments; see conciergectl help")
}

func browse(command string, args []string) (string, error) {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	query := url.Values{}
	option := func(flagName, queryName string) {
		flags.Func(flagName, "", func(value string) error {
			query.Set(queryName, value)
			return nil
		})
	}
	switch command {
	case "list":
		option("after-name", "afterName")
	case "versions":
		option("before-version", "beforeVersion")
	case "audit":
		option("page-token", "pageToken")
		option("action", "action")
	}
	invalid := fmt.Errorf("invalid %s arguments; see conciergectl help", command)
	if err := flags.Parse(args); err != nil {
		return "", invalid
	}
	var route string
	switch command {
	case "list":
		if flags.NArg() == 1 {
			route = resource(flags.Args())
		}
	case "versions":
		if flags.NArg() == 2 {
			route = resource(flags.Args()) + "/versions"
		}
	case "audit":
		if flags.NArg() == 0 {
			route = "/v1/system/audit"
		}
		if flags.NArg() == 1 {
			route = project(flags.Arg(0)) + "/audit"
		}
	}
	if route == "" {
		return "", invalid
	}
	if len(query) != 0 {
		route += "?" + query.Encode()
	}
	return route, nil
}

func project(id string) string { return "/v1/projects/" + url.PathEscape(id) }

func resource(args []string) string {
	route := project(args[0]) + "/secrets"
	if len(args) == 2 {
		route += "/" + url.PathEscape(args[1])
	}
	return route
}

func connection(authenticated bool) (*http.Client, string, string, error) {
	origin, err := url.Parse(os.Getenv("CONCIERGE_ORIGIN"))
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return nil, "", "", errors.New("CONCIERGE_ORIGIN must be an HTTPS origin")
	}
	var token string
	if authenticated {
		file, err := os.Open(os.Getenv("CONCIERGE_TOKEN_FILE"))
		if err != nil {
			return nil, "", "", errors.New("CONCIERGE_TOKEN_FILE must contain a bearer token")
		}
		defer file.Close()
		const maxTokenSize = 16 << 10
		raw, err := io.ReadAll(io.LimitReader(file, maxTokenSize+3))
		token = strings.TrimSpace(string(raw))
		clear(raw)
		if err != nil || len(raw) > maxTokenSize+2 || len(token) == 0 || len(token) > maxTokenSize || strings.ContainsAny(token, "\r\n\t ") {
			return nil, "", "", errors.New("CONCIERGE_TOKEN_FILE must contain a bearer token")
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if file := os.Getenv("CONCIERGE_CA"); file != "" {
		certificate, err := os.ReadFile(file)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(certificate) {
			return nil, "", "", errors.New("CONCIERGE_CA must contain a PEM certificate bundle")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	return &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, strings.TrimRight(origin.String(), "/"), token, nil
}
