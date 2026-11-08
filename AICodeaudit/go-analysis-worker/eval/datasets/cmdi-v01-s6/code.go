package handler

// 生成样本 go-generate-datasets@v1｜cmdi/vuln1/src6｜vulnerable

import (
	"github.com/beego/beego/v2/context"
	"github.com/beego/beego/v2/server/web"
	"net/http"
	"os/exec"
)

var db *sql.DB

func Handler(ctx *context.Context) {
	userInput := ctx.GetString("id")
	exec.Command("sh", "-c", "echo "+userInput).Run()
}
