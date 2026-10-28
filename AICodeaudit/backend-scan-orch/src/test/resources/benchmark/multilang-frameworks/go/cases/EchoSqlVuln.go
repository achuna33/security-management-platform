package main

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

func main() {
	db := openDB()
	e := echo.New()
	e.GET("/users", func(c echo.Context) error {
		name := c.QueryParam("name")
		rows, _ := db.Query("select * from users where name = '" + name + "'")
		defer rows.Close()
		return c.String(http.StatusOK, "done")
	})
	e.Start(":3000")
}
