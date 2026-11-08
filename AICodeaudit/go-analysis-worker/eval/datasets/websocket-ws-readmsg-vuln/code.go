package handler

// 生成样本 go-generate-datasets@v1|websocket/ws-readmsg-vuln|vulnerable

import (
	"database/sql"
	"net/http"

	"github.com/gorilla/websocket"
)

var db *sql.DB

var upgrader = websocket.Upgrader{}

func Handler(w http.ResponseWriter, r *http.Request) {
	conn, _ := upgrader.Upgrade(w, r, nil)
	_, msg, _ := conn.ReadMessage()
	db.Query("SELECT * FROM users WHERE name='" + string(msg) + "'")
	_ = conn.Close()
}
