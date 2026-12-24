package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type AuditExportPolicy struct {
	Detail          string   `json:"detail"`
	IncludeActions  []string `json:"includeActions"`
	ExcludeActions  []string `json:"excludeActions"`
	IncludeProjects []string `json:"includeProjects"`
	IncludeOutcomes []string `json:"includeOutcomes"`
}

var auditActionName = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,127}$`)

func LoadAuditExportPolicy(file string) (AuditExportPolicy, error) {
	if file == "" {
		return AuditExportPolicy{}, nil
	}
	config, err := os.Open(file)
	if err != nil {
		return AuditExportPolicy{}, errors.New("audit export policy unavailable")
	}
	defer config.Close()
	const maxPolicySize = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(config, maxPolicySize+1))
	if err != nil || len(raw) > maxPolicySize {
		return AuditExportPolicy{}, errors.New("invalid audit export policy size")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var policy AuditExportPolicy
	if decoder.Decode(&policy) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) ||
		(policy.Detail != "" && policy.Detail != "full" && policy.Detail != "minimal") {
		return AuditExportPolicy{}, errors.New("invalid audit export policy")
	}
	for _, actions := range [][]string{policy.IncludeActions, policy.ExcludeActions} {
		for _, action := range actions {
			if !auditActionName.MatchString(action) {
				return AuditExportPolicy{}, errors.New("invalid audit action selector")
			}
		}
	}
	for _, raw := range policy.IncludeProjects {
		if raw == "system" {
			continue
		}
		if _, err := projectID(raw); err != nil {
			return AuditExportPolicy{}, errors.New("invalid audit project selector")
		}
	}
	for _, outcome := range policy.IncludeOutcomes {
		var valid bool
		for code := codes.OK; code <= codes.Unauthenticated; code++ {
			valid = valid || code.String() == outcome
		}
		if !valid {
			return AuditExportPolicy{}, errors.New("invalid audit outcome selector")
		}
	}
	return policy, nil
}

func (p AuditExportPolicy) selected(event auditData) bool {
	project := event.Project
	if project == "" {
		project = "system"
	}
	return !slices.Contains(p.ExcludeActions, event.Action) &&
		(len(p.IncludeActions) == 0 || slices.Contains(p.IncludeActions, event.Action)) &&
		(len(p.IncludeProjects) == 0 || slices.Contains(p.IncludeProjects, project)) &&
		(len(p.IncludeOutcomes) == 0 || slices.Contains(p.IncludeOutcomes, event.Outcome))
}

func (m *Manager) AuditSecurityRejection(ctx context.Context, channel string, rejection error) {
	switch channel {
	case "http", "grpc", "oidc", "vault", "source":
	default:
		return
	}
	now := time.Now()
	m.securityMu.Lock()
	if now.Sub(m.securityWindow) >= time.Second {
		m.securityWindow, m.securityAttempts = now, 0
	}
	allowed := m.securityAttempts < 20
	if allowed {
		m.securityAttempts++
	}
	m.securityMu.Unlock()
	if !allowed {
		m.securityAudit.WithLabelValues(channel, "sampled").Inc()
		return
	}
	auditCtx, done := context.WithTimeout(context.WithoutCancel(ctx), 250*time.Millisecond)
	defer done()
	// Record a fixed action and status only. The rejected request, credentials
	// and provider message never enter the audit payload.
	recorded := status.Error(status.Code(rejection), "request denied")
	result := m.audited(auditCtx, uuid.Nil, auditData{Action: "security.reject." + channel}, func(pgx.Tx, *auditData) error {
		return recorded
	})
	if result == recorded {
		m.securityAudit.WithLabelValues(channel, "recorded").Inc()
	} else {
		m.securityAudit.WithLabelValues(channel, "unavailable").Inc()
	}
}
