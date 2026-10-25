package handler

// 生成样本 go-generate-datasets@v1｜regexp-injection/vuln2/src0｜vulnerable

import (
	"net/http"
	"regexp"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	re2, _ := regexp.Compile(userInput)
}
