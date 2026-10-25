package handler

// 生成样本 go-generate-datasets@v1｜pathtraver/safe1｜safe

import (
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	f, _ := os.Open("/data/static/known.txt"); defer f.Close()
}
