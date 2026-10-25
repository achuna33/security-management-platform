package handler

// 生成样本 go-generate-datasets@v1｜xss/vuln1/src3｜vulnerable

import (
	"net/http"
	"fmt"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	fmt.Fprintf(w, "<p>"+userInput+"</p>")
}
