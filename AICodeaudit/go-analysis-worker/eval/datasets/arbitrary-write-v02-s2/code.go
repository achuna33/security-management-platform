package handler

// 生成样本 go-generate-datasets@v1｜arbitrary-write/vuln2/src2｜vulnerable

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	f2, _ := os.Create("/tmp/" + userInput); defer f2.Close()
}
