package handler
// 漏洞：会话 Cookie 缺 Secure/HttpOnly（规则外 config-combo）
import ("net/http")
func Login(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: newSession(r), Path: "/"})
	// 缺陷：未设置 Secure=true 与 HttpOnly=true
	w.Write([]byte("ok"))
}
