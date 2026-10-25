package handler

// 生成样本 go-generate-datasets@v1｜xss/vuln3/src1｜vulnerable

import (
	"net/http"
	"fmt"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.PostFormValue("id")
	fmt.Fprint(w, userInput)
}
