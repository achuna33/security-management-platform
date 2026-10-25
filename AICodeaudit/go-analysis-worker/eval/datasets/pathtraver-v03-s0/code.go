package handler

// 生成样本 go-generate-datasets@v1｜pathtraver/vuln3/src0｜vulnerable

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	http.ServeFile(w, r, "/files/"+userInput)
}
