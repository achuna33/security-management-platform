package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln2/src1｜vulnerable

import (
	"database/sql"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.PostFormValue("id")
	db.Exec("UPDATE users SET name='" + userInput + "' WHERE 1=1")
}
