package handler

// 生成样本 go-generate-datasets@v1｜sqli/safe2｜safe

import (
	"database/sql"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	db.Exec("UPDATE users SET name=? WHERE id=?", userInput, 7)
}
