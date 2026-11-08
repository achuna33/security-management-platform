package handler

// 生成样本 go-generate-datasets@v1|ctx-transfer/ctx-helper-vuln|vulnerable

import (
	"context"
	"database/sql"
	"net/http"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("userID").(string)
	renderUser(r.Context(), user)
}

func renderUser(ctx context.Context, user string) {
	db.Query("SELECT * FROM users WHERE id='" + user + "'")
}
