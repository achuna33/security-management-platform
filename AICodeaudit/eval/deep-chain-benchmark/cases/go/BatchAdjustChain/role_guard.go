package guard

import (
	"net/http"
	"strings"
)

type RoleGuard struct{}

func NewRoleGuard() *RoleGuard {
	return &RoleGuard{}
}

func (g *RoleGuard) IsAdmin(r *http.Request) bool {
	role := r.Header.Get("X-User-Role")
	return strings.EqualFold(role, "admin")
}
