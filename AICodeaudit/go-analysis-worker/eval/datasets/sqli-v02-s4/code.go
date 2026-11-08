package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln2/src4｜vulnerable

import (
	"database/sql"
	"github.com/labstack/echo/v4"
	"net/http"
)

var db *sql.DB

func Handler(c echo.Context) error {
	userInput := c.QueryParam("id")
	db.Exec("UPDATE users SET name='" + userInput + "' WHERE 1=1")
	return nil
}
