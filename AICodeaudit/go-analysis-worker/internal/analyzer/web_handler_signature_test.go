package analyzer

import "testing"

// TODO-204/G2：签名兜底扩容——beego *context.Context / fasthttp *fasthttp.RequestCtx。
// 标准库 context.Context（无指针形态）不得命中（grpc/后台任务的 ctx 形参不是 Web handler）。
func TestWebHandlerSignatureCoversBeegoAndFasthttp(t *testing.T) {
	cases := []struct {
		sig    string
		expect bool
	}{
		{"func(w http.ResponseWriter, r *http.Request)", true},
		{"func(c *gin.Context)", true},
		{"func(ctx *context.Context)", true},                       // beego
		{"func(ctx *fasthttp.RequestCtx)", true},                   // fasthttp
		{"func(ctx context.Context) error", false},                 // 标准库无指针形态——非 Web
		{"func(name string, id int)", false},                       // 普通函数
	}
	for _, tc := range cases {
		fn := &function{signature: tc.sig}
		if got := hasWebHandlerSignature(fn); got != tc.expect {
			t.Fatalf("hasWebHandlerSignature(%q)=%v want %v", tc.sig, got, tc.expect)
		}
	}
}
