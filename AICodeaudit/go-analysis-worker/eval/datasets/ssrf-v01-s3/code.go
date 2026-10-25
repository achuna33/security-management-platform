package handler

// 生成样本 go-generate-datasets@v1｜ssrf/vuln1/src3｜vulnerable

import (
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	resp, _ := http.Get(userInput); defer resp.Body.Close()
}
