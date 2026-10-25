package handler

// 生成样本 go-generate-datasets@v1｜xss/vuln1/src0｜vulnerable

import (
	"net/http"
	"fmt"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	fmt.Fprintf(w, "<p>"+userInput+"</p>")
}
