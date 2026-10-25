package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln4/src3｜vulnerable

import (
	"database/sql"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	db.QueryContext(r.Context(), "SELECT * FROM t WHERE id='" + userInput + "'")
}
