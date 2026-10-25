package handler

// 生成样本 go-generate-datasets@v1｜ssrf/safe1｜safe

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	resp, _ := http.Get("https://api.internal.example.com/v1"); defer resp.Body.Close()
}
