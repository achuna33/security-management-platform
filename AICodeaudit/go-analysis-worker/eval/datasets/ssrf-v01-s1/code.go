package handler

// 生成样本 go-generate-datasets@v1｜ssrf/vuln1/src1｜vulnerable

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.PostFormValue("id")
	resp, _ := http.Get(userInput); defer resp.Body.Close()
}
