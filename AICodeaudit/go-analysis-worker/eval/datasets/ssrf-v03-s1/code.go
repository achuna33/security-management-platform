package handler

// 生成样本 go-generate-datasets@v1｜ssrf/vuln3/src1｜vulnerable

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.PostFormValue("id")
	req, _ := http.NewRequest("GET", userInput, nil); _ = req
}
