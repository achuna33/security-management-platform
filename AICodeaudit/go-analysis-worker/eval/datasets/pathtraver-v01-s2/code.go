package handler

// 生成样本 go-generate-datasets@v1｜pathtraver/vuln1/src2｜vulnerable

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"os"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	f, _ := os.Open("/data/" + userInput); defer f.Close()
}
