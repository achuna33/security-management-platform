package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln3/src1｜vulnerable

import (
	"database/sql"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.PostFormValue("id")
	db.QueryRow("SELECT secret FROM t WHERE k='" + userInput + "'")
}
