package handler

import (
	"encoding/json"
	"net/http"
)

func RegisterAdminRoutes(mux *http.ServeMux, sessions *SessionStore) {
	mux.HandleFunc("/admin/config", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session_id")
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		role := sessions.GetRole(cookie.Value)
		if role != "admin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"config": "updated"})
	})
}
