package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln4/src4｜vulnerable

import (
	"database/sql"
	"github.com/labstack/echo/v4"
	"net/http"
)

var db *sql.DB

func Handler(c echo.Context) error {
	userInput := c.QueryParam("id")
	db.QueryContext(r.Context(), "SELECT * FROM t WHERE id='"+userInput+"'")
	return nil
}
