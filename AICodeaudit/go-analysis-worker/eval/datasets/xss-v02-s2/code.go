package handler

// 生成样本 go-generate-datasets@v1｜xss/vuln2/src2｜vulnerable

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"fmt"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	fmt.Fprintln(w, userInput)
}
