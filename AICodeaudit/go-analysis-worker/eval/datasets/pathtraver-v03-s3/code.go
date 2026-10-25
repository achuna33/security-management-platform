package handler

// 生成样本 go-generate-datasets@v1｜pathtraver/vuln3/src3｜vulnerable

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	http.ServeFile(w, r, "/files/"+userInput)
}
