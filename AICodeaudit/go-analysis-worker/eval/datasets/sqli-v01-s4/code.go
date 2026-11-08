package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln1/src4｜vulnerable

import (
	"database/sql"
	"github.com/labstack/echo/v4"
	"net/http"
)

var db *sql.DB

func Handler(c echo.Context) error {
	userInput := c.QueryParam("id")
	db.Query("SELECT * FROM users WHERE id='" + userInput + "'")
	return nil
}
