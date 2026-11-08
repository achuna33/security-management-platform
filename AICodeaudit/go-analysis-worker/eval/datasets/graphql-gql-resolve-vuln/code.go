package handler

// 生成样本 go-generate-datasets@v1|graphql/gql-resolve-vuln|vulnerable

import (
	"database/sql"

	"github.com/graphql-go/graphql"
)

var db *sql.DB

var resolveUser = func(p graphql.ResolveParams) (interface{}, error) {
	name, _ := p.Args["name"].(string)
	db.Query("SELECT * FROM users WHERE name='" + name + "'")
	return "ok", nil
}
