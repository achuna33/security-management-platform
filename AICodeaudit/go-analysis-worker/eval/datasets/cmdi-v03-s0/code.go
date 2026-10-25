package handler

// 生成样本 go-generate-datasets@v1｜cmdi/vuln3/src0｜vulnerable

import (
	"net/http"
	"os/exec"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.URL.Query().Get("id")
	exec.Command(userInput).Run()
}
