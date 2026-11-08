package handler

// 生成样本 go-generate-datasets@v1｜cmdi/vuln2/src4｜vulnerable

import (
	"github.com/labstack/echo/v4"
	"net/http"
	"os/exec"
)

var db *sql.DB

func Handler(c echo.Context) error {
	userInput := c.QueryParam("id")
	exec.CommandContext(r.Context(), "sh", "-c", userInput).Run()
	return nil
}
