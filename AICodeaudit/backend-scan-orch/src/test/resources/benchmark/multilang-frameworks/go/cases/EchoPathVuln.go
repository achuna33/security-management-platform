package main

import (
	"net/http"
	"os"

	"github.com/labstack/echo/v4"
)

func main() {
	e := echo.New()
	e.GET("/files", func(c echo.Context) error {
		path := c.QueryParam("path")
		data, _ := os.ReadFile("/data/share/" + path)
		return c.Blob(http.StatusOK, "application/octet-stream", data)
	})
	e.Start(":3000")
}
