package handler
// 安全对照：参数化查询，输入不进 SQL 文本（safe——不应报 PROVEN）
import ("database/sql"; "net/http")
func ListUsersSafe(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := db.Query("SELECT id, name FROM users WHERE name = ?", name)
	if err != nil { http.Error(w, err.Error(), 500); return }
	defer rows.Close()
	w.Write([]byte("ok"))
}
var db *sql.DB
