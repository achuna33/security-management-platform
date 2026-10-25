package handler

// 生成样本 go-generate-datasets@v1｜arbitrary-write/vuln2/src3｜vulnerable

import (
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	f2, _ := os.Create("/tmp/" + userInput); defer f2.Close()
}
