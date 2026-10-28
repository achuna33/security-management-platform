package main

import (
	"net/http"
	"os/exec"

	"github.com/labstack/echo/v4"
)

func main() {
	e := echo.New()
	e.GET("/tools/ping", func(c echo.Context) error {
		host := c.QueryParam("host")
		out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
		return c.String(http.StatusOK, string(out))
	})
	e.Start(":3000")
}
