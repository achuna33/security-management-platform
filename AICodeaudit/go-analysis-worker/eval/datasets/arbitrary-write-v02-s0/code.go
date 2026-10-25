package handler

// 生成样本 go-generate-datasets@v1｜arbitrary-write/vuln2/src0｜vulnerable

import (
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	f2, _ := os.Create("/tmp/" + userInput); defer f2.Close()
}
