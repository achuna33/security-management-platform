package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln4/src0｜vulnerable

import (
	"database/sql"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	db.QueryContext(r.Context(), "SELECT * FROM t WHERE id='" + userInput + "'")
}
