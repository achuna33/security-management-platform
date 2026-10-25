package handler

// 生成样本 go-generate-datasets@v1｜xss/safe1｜safe

import (
	"html"
	"net/http"
	"fmt"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(userInput))
}
