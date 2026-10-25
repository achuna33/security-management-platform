package handler

// 生成样本 go-generate-datasets@v1｜regexp-injection/vuln2/src3｜vulnerable

import (
	"net/http"
	"regexp"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	re2, _ := regexp.Compile(userInput)
}
