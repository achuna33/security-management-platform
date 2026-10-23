package handler
// 漏洞：金额可信客户端——下单金额取自请求而非服务端定价（规则外 business-logic）
import ("encoding/json"; "net/http")
type OrderReq struct { Sku string `json:"sku"`; AmountCents int64 `json:"amountCents"` }
func CreateOrder(w http.ResponseWriter, r *http.Request) {
	var req OrderReq
	json.NewDecoder(r.Body).Decode(&req)
	// 缺陷：未按 SKU 从服务端价格表取金额，直接信任 req.AmountCents
	createOrderDb(req.Sku, req.AmountCents)
	w.Write([]byte("created"))
}
