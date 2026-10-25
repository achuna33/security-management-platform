package handler

// 生成样本 go-generate-datasets@v1｜arbitrary-write/safe1｜safe

import (
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	_ = os.WriteFile("/tmp/fixed.bin", []byte("x"), 0644)
}
