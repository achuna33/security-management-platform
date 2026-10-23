package handler
// 漏洞：弱随机——重置令牌用 math/rand 生成可预测（规则外 semantic-crypto）
import ("math/rand"; "net/http")
func GenResetToken(w http.ResponseWriter, r *http.Request) {
	token := rand.Int63() // 可预测：未用 crypto/rand
	saveResetToken(token)
	w.Write([]byte("token sent"))
}
