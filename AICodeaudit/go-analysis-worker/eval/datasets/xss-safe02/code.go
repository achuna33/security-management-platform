package handler

// 生成样本 go-generate-datasets@v1｜xss/safe2｜safe

import (
	"io"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	_, _ = io.WriteString(w, "done")
}
