package handler

// 生成样本 go-generate-datasets@v1｜arbitrary-write/vuln1/src0｜vulnerable

import (
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	_ = os.WriteFile("/tmp/out-"+userInput, []byte("x"), 0644)
}
