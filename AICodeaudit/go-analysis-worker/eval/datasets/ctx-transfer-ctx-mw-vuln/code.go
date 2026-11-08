package handler

// 生成样本 go-generate-datasets@v1|ctx-transfer/ctx-mw-vuln|vulnerable

import (
	"context"
	"database/sql"
	"net/http"
)

var db *sql.DB

func authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("X-Token")
		ctx := context.WithValue(r.Context(), "userToken", token)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func Handler(w http.ResponseWriter, r *http.Request) {
	token, _ := r.Context().Value("userToken").(string)
	db.Query("SELECT * FROM sessions WHERE token='" + token + "'")
}
