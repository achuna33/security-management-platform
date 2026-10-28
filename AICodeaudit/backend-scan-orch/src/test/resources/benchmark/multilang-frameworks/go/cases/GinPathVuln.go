package main

import (
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.Default()
	r.GET("/files", func(c *gin.Context) {
		path := c.Query("path")
		data, _ := os.ReadFile("/data/share/" + path)
		c.Data(http.StatusOK, "application/octet-stream", data)
	})
	r.Run(":3000")
}
