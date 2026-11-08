package handler

// 生成样本 go-generate-datasets@v1｜xss/vuln2/src3｜vulnerable

import (
	"fmt"
	"net/http"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	fmt.Fprintln(w, userInput)
}
