package handler
// 漏洞：越权删除（BOLA）——删除接口只收 id 不校验资源归属（规则外 business-logic）
import ("net/http"; "strconv")
func DeleteComment(w http.ResponseWriter, r *http.Request) {
	uid := r.Context().Value("uid").(int)
	id, _ := strconv.Atoi(r.URL.Query().Get("id"))
	// 缺陷：DELETE 无 owner 条件，任何登录用户可删任意评论
	deleteCommentDb(id)
	_ = uid
	w.WriteHeader(204)
}
