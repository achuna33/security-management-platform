package handler

// 生成样本 go-generate-datasets@v1｜pathtraver/vuln1/src1｜vulnerable

import (
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.PostFormValue("id")
	f, _ := os.Open("/data/" + userInput); defer f.Close()
}
