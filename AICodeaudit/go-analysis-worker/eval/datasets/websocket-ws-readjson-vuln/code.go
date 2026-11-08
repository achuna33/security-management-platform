package handler

// 生成样本 go-generate-datasets@v1|websocket/ws-readjson-vuln|vulnerable

import (
	"database/sql"
	"net/http"

	"github.com/gorilla/websocket"
)

var db *sql.DB

var upgrader = websocket.Upgrader{}

func Handler(w http.ResponseWriter, r *http.Request) {
	conn, _ := upgrader.Upgrade(w, r, nil)
	var data map[string]interface{}
	_ = conn.ReadJSON(&data)
	name, _ := data["name"].(string)
	db.Query("SELECT * FROM users WHERE name='" + name + "'")
	_ = conn.Close()
}
