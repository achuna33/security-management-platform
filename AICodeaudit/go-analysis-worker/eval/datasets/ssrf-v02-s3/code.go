package handler

// 生成样本 go-generate-datasets@v1｜ssrf/vuln2/src3｜vulnerable

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	_, _ = http.Post(userInput, "text/plain", nil)
}
