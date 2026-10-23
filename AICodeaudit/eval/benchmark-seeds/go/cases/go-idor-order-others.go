package handler
// 漏洞：越权（IDOR）——用 id 查订单但未校验归属，可查任意用户订单（规则外 business-logic）
import ("encoding/json"; "net/http"; "strconv")
func GetOrder(w http.ResponseWriter, r *http.Request) {
	uid := r.Context().Value("uid").(int)
	orderId, _ := strconv.Atoi(r.URL.Query().Get("id"))
	// 缺陷：只按 orderId 查询，未加 user_id = uid 条件
	order := dbQueryOrder(orderId)
	json.NewEncoder(w).Encode(order)
	_ = uid
}
