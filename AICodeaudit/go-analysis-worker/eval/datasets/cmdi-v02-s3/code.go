package handler

// 生成样本 go-generate-datasets@v1｜cmdi/vuln2/src3｜vulnerable

import (
	"net/http"
	"os/exec"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	exec.CommandContext(r.Context(), "sh", "-c", userInput).Run()
}
