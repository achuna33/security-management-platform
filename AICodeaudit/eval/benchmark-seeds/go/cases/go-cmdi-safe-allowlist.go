package handler
// 安全对照：文件名经白名单校验后使用，无命令注入面（safe）
import ("net/http"; "os/exec")
var allowed = map[string]bool{"a.png": true, "b.png": true}
func ConvertSafe(w http.ResponseWriter, r *http.Request) {
	file := r.FormValue("file")
	if !allowed[file] { http.Error(w, "invalid file", 400); return }
	out, _ := exec.Command("convert", file, "-resize", "50x50").Output()
	w.Write(out)
}
