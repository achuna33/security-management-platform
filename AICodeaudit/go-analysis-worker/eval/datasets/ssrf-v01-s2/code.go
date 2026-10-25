package handler

// 生成样本 go-generate-datasets@v1｜ssrf/vuln1/src2｜vulnerable

import (
	"github.com/gin-gonic/gin"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	resp, _ := http.Get(userInput); defer resp.Body.Close()
}
