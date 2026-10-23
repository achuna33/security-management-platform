package handler
// 漏洞：SSRF——用户可控 URL 服务端直接请求（规则内类目 taint）
import ("io"; "net/http")
func FetchPreview(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	resp, err := http.Get(target)
	if err != nil { http.Error(w, err.Error(), 502); return }
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}
