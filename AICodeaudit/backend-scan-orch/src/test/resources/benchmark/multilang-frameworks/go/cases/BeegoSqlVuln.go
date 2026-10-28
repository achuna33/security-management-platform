package controllers

import (
	"github.com/beego/beego/v2/server/web"
)

type UserController struct {
	web.Controller
}

func (c *UserController) List() {
	name := c.GetString("name")
	db := openDB()
	rows, _ := db.Query("select * from users where name = '" + name + "'")
	defer rows.Close()
	c.Ctx.WriteString("done")
}
