package handler

// 生成样本 go-generate-datasets@v1|graphql/gqlgen-resolver-vuln|vulnerable

import (
	"context"
	"database/sql"
)

var db *sql.DB

type User struct{ ID string }

type queryResolver struct{}

func (r *queryResolver) User(ctx context.Context, name string) (*User, error) {
	db.Query("SELECT * FROM users WHERE name='" + name + "'")
	return nil, nil
}
