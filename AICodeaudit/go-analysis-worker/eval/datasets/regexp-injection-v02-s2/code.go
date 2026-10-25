package handler

// 生成样本 go-generate-datasets@v1｜regexp-injection/vuln2/src2｜vulnerable

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"regexp"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	re2, _ := regexp.Compile(userInput)
}
