package handler

// 生成样本 go-generate-datasets@v1｜ssrf/safe2｜safe

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	_, _ = http.Post("https://static.example.com/upload", "text/plain", nil)
}
