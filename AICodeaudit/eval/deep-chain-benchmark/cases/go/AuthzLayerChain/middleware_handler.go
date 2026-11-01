package handler

import (
	"encoding/json"
	"net/http"
)

func RegisterAuthzRoutes(mux *http.ServeMux, guard *RoleGuard) {
	// Handler checks role but delegates actual decision to guard
	mux.HandleFunc("/admin/settings", func(w http.ResponseWriter, r *http.Request) {
		if !guard.IsAdmin(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"settings": "updated"})
	})
}
