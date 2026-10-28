package main

import (
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.Default()
	r.GET("/tools/ping", func(c *gin.Context) {
		host := c.Query("host")
		out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
		c.String(http.StatusOK, string(out))
	})
	r.Run(":3000")
}
