package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/manager"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	csi "sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"
)

func ESO(service *manager.Manager) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /eso/v1/projects/{project}/secrets/{name}", func(w http.ResponseWriter, r *http.Request) {
		if manager.Actor(r.Context()).Namespace == "" {
			http.Error(w, "workload identity required", http.StatusForbidden)
			return
		}
		var number uint64
		if version := r.URL.Query().Get("version"); version != "" {
			var err error
			number, err = strconv.ParseUint(version, 10, 64)
			if err != nil {
				http.Error(w, "invalid version", http.StatusBadRequest)
				return
			}
		}
		value, err := service.ReadSecret(r.Context(), &api.ReadSecretRequest{
			ProjectId: r.PathValue("project"), Name: r.PathValue("name"), Version: number})
		if err != nil {
			httpCode := http.StatusInternalServerError
			switch status.Code(err) {
			case codes.InvalidArgument:
				httpCode = http.StatusBadRequest
			case codes.PermissionDenied:
				httpCode = http.StatusForbidden
			case codes.NotFound:
				httpCode = http.StatusNotFound
			case codes.Unavailable, codes.FailedPrecondition:
				httpCode = http.StatusServiceUnavailable
			}
			http.Error(w, status.Convert(err).Message(), httpCode)
			return
		}
		defer clear(value.Value)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Secret-Version", strconv.FormatUint(value.Version.Number, 10))
		_ = json.NewEncoder(w).Encode(map[string]string{
			"value": base64.StdEncoding.EncodeToString(value.Value), "version": strconv.FormatUint(value.Version.Number, 10),
		})
	})
	return mux
}

type CSI struct {
	csi.UnimplementedCSIDriverProviderServer
	Client   api.ManagerClient
	Audience string
}

type object struct {
	Name    string `json:"name"`
	File    string `json:"file"`
	Version uint64 `json:"version,omitempty"`
}

func (*CSI) Version(context.Context, *csi.VersionRequest) (*csi.VersionResponse, error) {
	return &csi.VersionResponse{Version: "v1alpha1", RuntimeName: "secret-manager", RuntimeVersion: "0.1.1"}, nil
}

func (p *CSI) Mount(ctx context.Context, req *csi.MountRequest) (*csi.MountResponse, error) {
	var attributes map[string]string
	if json.Unmarshal([]byte(req.Attributes), &attributes) != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid mount attributes")
	}
	var permissions int32 = 0o400
	if req.Permission != "" && json.Unmarshal([]byte(req.Permission), &permissions) != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid file permissions")
	}
	if permissions < 0 || permissions > 0o777 {
		return nil, status.Error(codes.InvalidArgument, "invalid file permissions")
	}
	var objects []object
	decoder := json.NewDecoder(strings.NewReader(attributes["objects"]))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&objects) != nil || len(objects) == 0 || len(objects) > 32 {
		return nil, status.Error(codes.InvalidArgument, "mount requires between 1 and 32 objects")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, status.Error(codes.InvalidArgument, "invalid object list")
	}
	usedPaths, usedNames := map[string]bool{}, map[string]bool{}
	for _, item := range objects {
		if !manager.ValidName(item.Name) || !manager.ValidName(item.File) || usedPaths[item.File] || usedNames[item.Name] {
			return nil, status.Error(codes.InvalidArgument, "mount requires unique DNS label names and file names")
		}
		usedPaths[item.File], usedNames[item.Name] = true, true
	}

	var tokens map[string]struct {
		Token string `json:"token"`
	}
	if json.Unmarshal([]byte(attributes["csi.storage.k8s.io/serviceAccount.tokens"]), &tokens) != nil {
		return nil, status.Error(codes.Unauthenticated, "pod TokenRequest credential required")
	}
	token := tokens[p.Audience].Token
	if !boundToPod(token, attributes["csi.storage.k8s.io/pod.namespace"], attributes["csi.storage.k8s.io/pod.uid"]) {
		return nil, status.Error(codes.Unauthenticated, "credential must be bound to the mounting pod")
	}
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
	reply := &csi.MountResponse{}
	var bytes int
	for _, item := range objects {
		result, err := p.Client.ReadSecret(ctx, &api.ReadSecretRequest{
			ProjectId: attributes["projectID"], Name: item.Name, Version: item.Version,
		})
		if err != nil {
			discardMount(reply)
			return nil, err
		}
		bytes += len(result.Value)
		if bytes > 1<<20 {
			clear(result.Value)
			discardMount(reply)
			return nil, status.Error(codes.ResourceExhausted, "mount is larger than 1 MiB")
		}
		reply.Files = append(reply.Files, &csi.File{Path: item.File, Mode: permissions & 0o444,
			Contents: result.Value})
		reply.ObjectVersion = append(reply.ObjectVersion, &csi.ObjectVersion{
			Id:      attributes["projectID"] + "/" + item.Name,
			Version: strconv.FormatUint(result.Version.Number, 10),
		})
	}
	return reply, nil
}

func discardMount(reply *csi.MountResponse) {
	for _, file := range reply.Files {
		clear(file.Contents)
	}
}

// TokenReview in the backend authenticates the JWT before serving any secret.
// The extra check matches the authenticated JWT's bound-object claims to the CSI request.
func boundToPod(token, namespace, uid string) bool {
	if len(token) > 16<<10 || namespace == "" || uid == "" {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		Kubernetes struct {
			Namespace string `json:"namespace"`
			Pod       struct {
				UID string `json:"uid"`
			} `json:"pod"`
		} `json:"kubernetes.io"`
	}
	return json.Unmarshal(payload, &claims) == nil &&
		claims.Kubernetes.Namespace == namespace && claims.Kubernetes.Pod.UID == uid
}
