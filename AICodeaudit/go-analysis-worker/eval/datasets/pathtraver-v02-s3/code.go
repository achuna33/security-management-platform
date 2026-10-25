package handler

// 生成样本 go-generate-datasets@v1｜pathtraver/vuln2/src3｜vulnerable

import (
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	_, _ = os.ReadFile("/data/" + userInput)
}
