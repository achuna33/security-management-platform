package handler

// 生成样本 go-generate-datasets@v1｜xss/vuln1/src2｜vulnerable

import (
	"fmt"
	"github.com/gin-gonic/gin"
	"net/http"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	fmt.Fprintf(w, "<p>"+userInput+"</p>")
}
