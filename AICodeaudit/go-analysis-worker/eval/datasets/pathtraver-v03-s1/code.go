package handler

// 生成样本 go-generate-datasets@v1｜pathtraver/vuln3/src1｜vulnerable

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.PostFormValue("id")
	http.ServeFile(w, r, "/files/"+userInput)
}
