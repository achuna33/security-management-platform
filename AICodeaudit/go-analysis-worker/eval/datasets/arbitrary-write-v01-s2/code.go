package handler

// 生成样本 go-generate-datasets@v1｜arbitrary-write/vuln1/src2｜vulnerable

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	_ = os.WriteFile("/tmp/out-"+userInput, []byte("x"), 0644)
}
