package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func main() {
	db := openDB()
	r := gin.Default()
	r.GET("/users", func(c *gin.Context) {
		name := c.Query("name")
		rows, _ := db.Query("select * from users where name = '" + name + "'")
		defer rows.Close()
		c.String(http.StatusOK, "done")
	})
	r.Run(":3000")
}
