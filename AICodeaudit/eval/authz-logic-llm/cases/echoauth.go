package middleware

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

func RequireToken(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if c.Request().Header.Get("X-Auth-Token") == "" {
			c.JSON(http.StatusUnauthorized, map[string]string{"error": "missing token"})
		}
		err := next(c)
		if err != nil {
			return err
		}
		return nil
	}
}
