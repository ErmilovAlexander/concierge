package manager

import (
	"encoding/base64"
	"strings"
	"unicode"
	"unicode/utf8"
)

const groupPrincipalPrefix = "oidc-group:"

func GroupPrincipal(name string) (string, bool) {
	if name == "" || len(name) > 256 || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return "", false
	}
	return groupPrincipalPrefix + base64.RawURLEncoding.EncodeToString([]byte(name)), true
}

func validGroupPrincipal(principal string) bool {
	encoded, ok := strings.CutPrefix(principal, groupPrincipalPrefix)
	if !ok || len(encoded) > base64.RawURLEncoding.EncodedLen(256) {
		return false
	}
	group, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	canonical, valid := GroupPrincipal(string(group))
	return err == nil && valid && canonical == principal
}

func (i Identity) principals() []string {
	principals := []string{i.Principal}
	if i.Namespace != "" || !strings.HasPrefix(i.Principal, "oidc:") {
		return principals
	}
	for _, group := range i.Groups {
		if validGroupPrincipal(group) {
			principals = append(principals, group)
		}
	}
	return principals
}
