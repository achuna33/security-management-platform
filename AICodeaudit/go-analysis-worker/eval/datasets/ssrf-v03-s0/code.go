package handler

// 生成样本 go-generate-datasets@v1｜ssrf/vuln3/src0｜vulnerable

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	req, _ := http.NewRequest("GET", userInput, nil); _ = req
}
