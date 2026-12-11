package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"example.com/secret-manager/internal/manager"
)

type namespace struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

func (n namespace) active() bool {
	return n.Status.Phase == "Active" && manager.ValidName(n.Metadata.Name)
}

func (k *Kubernetes) ListNamespaces(ctx context.Context, cursor string) ([]string, string, error) {
	query := url.Values{"limit": {"200"}}
	if cursor != "" {
		query.Set("continue", cursor)
	}
	var page struct {
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []namespace `json:"items"`
	}
	if _, err := k.readNamespace(ctx, k.namespaceEndpoint+"?"+query.Encode(), &page); err != nil {
		return nil, "", err
	}
	var active []string
	for _, item := range page.Items {
		if item.active() {
			active = append(active, item.Metadata.Name)
		}
	}
	return active, page.Metadata.Continue, nil
}

func (k *Kubernetes) ActiveNamespace(ctx context.Context, name string) (bool, error) {
	if !manager.ValidName(name) {
		return false, nil
	}
	var item namespace
	found, err := k.readNamespace(ctx, k.namespaceEndpoint+"/"+name, &item)
	return found && item.active() && item.Metadata.Name == name, err
}

func (k *Kubernetes) readNamespace(ctx context.Context, endpoint string, target any) (bool, error) {
	credential, err := os.ReadFile(k.token)
	if err != nil {
		return false, err
	}
	defer clear(credential)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(credential)))
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && !strings.Contains(endpoint, "?") {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, errors.New("Kubernetes API rejected namespace request")
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(target); err != nil {
		return false, err
	}
	return true, nil
}
