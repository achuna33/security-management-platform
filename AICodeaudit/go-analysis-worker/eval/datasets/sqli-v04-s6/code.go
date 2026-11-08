package handler

// 生成样本 go-generate-datasets@v1｜sqli/vuln4/src6｜vulnerable

import (
	"database/sql"
	"github.com/beego/beego/v2/context"
	"github.com/beego/beego/v2/server/web"
	"net/http"
)

var db *sql.DB

func Handler(ctx *context.Context) {
	userInput := ctx.GetString("id")
	db.QueryContext(r.Context(), "SELECT * FROM t WHERE id='"+userInput+"'")
}
