package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln3/src4｜vulnerable

import (
	"database/sql"
	"github.com/labstack/echo/v4"
	"net/http"
)

var db *sql.DB

func Handler(c echo.Context) error {
	userInput := c.QueryParam("id")
	db.QueryRow("SELECT secret FROM t WHERE k='" + userInput + "'")
	return nil
}
