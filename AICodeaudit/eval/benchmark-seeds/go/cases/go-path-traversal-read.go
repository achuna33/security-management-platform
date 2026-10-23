package handler
// 漏洞：路径穿越——用户输入拼接文件路径读任意文件（规则内类目 taint）
import ("io"; "net/http"; "os")
func Download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	f, err := os.Open("/data/uploads/" + name)
	if err != nil { http.Error(w, err.Error(), 404); return }
	defer f.Close()
	io.Copy(w, f)
}
