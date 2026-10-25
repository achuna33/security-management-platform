package handler

// 生成样本 go-generate-datasets@v1｜cmdi/vuln1/src2｜vulnerable

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"os/exec"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	exec.Command("sh", "-c", "echo "+userInput).Run()
}
