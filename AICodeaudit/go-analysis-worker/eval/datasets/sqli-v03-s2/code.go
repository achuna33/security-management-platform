package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln3/src2｜vulnerable

import (
	"database/sql"
	"github.com/gin-gonic/gin"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	db.QueryRow("SELECT secret FROM t WHERE k='" + userInput + "'")
}
