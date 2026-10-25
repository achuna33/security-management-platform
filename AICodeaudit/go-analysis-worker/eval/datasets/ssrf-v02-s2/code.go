package handler

// 生成样本 go-generate-datasets@v1｜ssrf/vuln2/src2｜vulnerable

import (
	"github.com/gin-gonic/gin"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	_, _ = http.Post(userInput, "text/plain", nil)
}
