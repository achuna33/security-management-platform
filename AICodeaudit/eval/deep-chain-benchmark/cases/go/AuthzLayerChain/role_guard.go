package handler

import (
	"net/http"
	"strings"
)

// RoleGuard — checks role from request header (client-controlled)
// Should validate against session/JWT claims instead
type RoleGuard struct{}

func NewRoleGuard() *RoleGuard {
	return &RoleGuard{}
}

func (g *RoleGuard) IsAdmin(r *http.Request) bool {
	role := r.Header.Get("X-User-Role")
	return strings.EqualFold(role, "admin")
}
