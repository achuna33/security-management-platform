package handler

import (
	"encoding/json"
	"net/http"
	"benchmark/go/batchadjust/guard"
)

func RegisterAdjustRoutes(mux *http.ServeMux, g *guard.RoleGuard) {
	mux.HandleFunc("/admin/batch-adjust", func(w http.ResponseWriter, r *http.Request) {
		if !g.IsAdmin(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "adjusted"})
	})
}
