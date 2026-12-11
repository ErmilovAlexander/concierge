package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestKubernetesNamespaceDiscovery(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer manager-token" || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/namespaces":
			if r.URL.Query().Get("limit") != "200" || r.URL.Query().Get("continue") != "cursor+/=" {
				t.Error("pagination query was not preserved")
			}
			fmt.Fprint(w, `{"metadata":{"continue":"next"},"items":[
				{"metadata":{"name":"apps"},"status":{"phase":"Active"}},
				{"metadata":{"name":"shutting-down"},"status":{"phase":"Terminating"}}]}`)
		case "/api/v1/namespaces/apps":
			fmt.Fprint(w, `{"metadata":{"name":"apps"},"status":{"phase":"Active"}}`)
		case "/api/v1/namespaces/shutting-down":
			fmt.Fprint(w, `{"metadata":{"name":"shutting-down"},"status":{"phase":"Terminating"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("manager-token"), 0600); err != nil {
		t.Fatal(err)
	}
	source := &Kubernetes{client: server.Client(), token: path, namespaceEndpoint: server.URL + "/api/v1/namespaces"}
	names, next, err := source.ListNamespaces(context.Background(), "cursor+/=")
	if err != nil || next != "next" || !reflect.DeepEqual(names, []string{"apps"}) {
		t.Fatalf("unexpected namespace page: %v %q %v", names, next, err)
	}
	for name, want := range map[string]bool{"apps": true, "shutting-down": false, "missing": false} {
		active, err := source.ActiveNamespace(context.Background(), name)
		if err != nil || active != want {
			t.Fatalf("namespace %q is active=%v: %v", name, active, err)
		}
	}
}
