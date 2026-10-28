package controllers

import (
	"os/exec"

	"github.com/beego/beego/v2/server/web"
)

type ToolController struct {
	web.Controller
}

func (c *ToolController) Ping() {
	host := c.GetString("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
	c.Ctx.WriteString(string(out))
}
