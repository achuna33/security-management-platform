package controllers

import (
	"os"

	"github.com/beego/beego/v2/server/web"
)

type FileController struct {
	web.Controller
}

func (c *FileController) Read() {
	path := c.GetString("path")
	data, _ := os.ReadFile("/data/share/" + path)
	c.Ctx.Output.Body(data)
}
