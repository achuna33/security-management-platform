package main
// 漏洞：调试端点暴露——pprof 挂在生产路由无鉴权（规则外 config-combo）
import ("net/http"; _ "net/http/pprof")
func main() {
	http.ListenAndServe(":8080", nil) // pprof 随默认 mux 暴露在 /debug/pprof
}
