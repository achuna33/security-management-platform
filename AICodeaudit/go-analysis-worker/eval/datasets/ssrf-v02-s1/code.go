package handler

// 生成样本 go-generate-datasets@v1｜ssrf/vuln2/src1｜vulnerable

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.PostFormValue("id")
	_, _ = http.Post(userInput, "text/plain", nil)
}
