package handler
// 漏洞：SQL 注入——用户输入直接拼接进 SQL 查询（规则内类目 taint）
import ("database/sql"; "net/http")
func ListUsers(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := db.Query("SELECT * FROM users WHERE name = '" + name + "'")
	if err != nil { http.Error(w, err.Error(), 500); return }
	defer rows.Close()
	w.Write([]byte("ok"))
}
var db *sql.DB
