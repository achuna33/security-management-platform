package handler
// 漏洞：命令注入——request 参数直接进入 exec.Command（规则内类目 taint）
import ("net/http"; "os/exec")
func Convert(w http.ResponseWriter, r *http.Request) {
	file := r.FormValue("file")
	out, err := exec.Command("convert", file, "-resize", "50x50").Output()
	if err != nil { http.Error(w, err.Error(), 500); return }
	w.Write(out)
}
