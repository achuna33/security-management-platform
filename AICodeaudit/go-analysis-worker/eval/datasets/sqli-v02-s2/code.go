package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln2/src2｜vulnerable

import (
	"database/sql"
	"github.com/gin-gonic/gin"
	"net/http"
	_ "embed"
)

var db *sql.DB

func Handler(c *gin.Context) {
	userInput := c.Query("id")
	db.Exec("UPDATE users SET name='" + userInput + "' WHERE 1=1")
}
