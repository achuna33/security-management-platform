package handler
// 漏洞：反射型 XSS——用户输入未转义直接写回响应（规则内类目 taint）
import ("fmt"; "net/http")
func Greet(w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get("user")
	fmt.Fprintf(w, "<h1>Hello, %s!</h1>", user)
}
