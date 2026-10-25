package handler

// 生成样本 go-generate-datasets@v1｜pathtraver/vuln2/src1｜vulnerable

import (
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.PostFormValue("id")
	_, _ = os.ReadFile("/data/" + userInput)
}
