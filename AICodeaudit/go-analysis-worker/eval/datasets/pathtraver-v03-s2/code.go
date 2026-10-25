package handler

// 生成样本 go-generate-datasets@v1｜pathtraver/vuln3/src2｜vulnerable

import (
	"github.com/gin-gonic/gin"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	http.ServeFile(w, r, "/files/"+userInput)
}
