package analyzer

import "testing"

// TODO-204/G3：源指示器 receiver 证据约束——同名撞车（.query(/.form[）在无 Web 上下文
// 形参的函数里降 UNKNOWN(20) 不删源；有 Web 形参保持 WEB_REQUEST(50)。
// 端到端断言走 finding 的 ScoreBreakdown.basePercent（与基准同一口径）。
func TestReceiverEvidenceDowngradesNonWebContextSource(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2g3\n\ngo 1.22\n",
		"main.go": `package v2g3

import (
	"database/sql"
	"net/http"
)

var db2 *sql.DB

// 无 Web 形参：ORM 风格 x.Query(...) 撞 .query( 指示器——源保住（召回）但降 UNKNOWN(20)
func loadNames(x *ORM) string {
	v := x.Query("names")
	db2.Exec("INSERT " + v)
	return v
}

// 有 Web 形参：方法形态 r.Form.Get 保持 WEB_REQUEST(50)（索引 Subscript 见遗留注记）
func Handler(w http.ResponseWriter, r *http.Request) {
	v := r.Form.Get("id")
	db2.Exec("INSERT " + v)
	_ = w
}

type ORM struct{}

func (o *ORM) Query(s string) string { return s }
`,
	}, nil)
	byBase := map[int]int{}
	for _, f := range result.Findings {
		if base, ok := f.ScoreBreakdown["basePercent"].(int); ok {
			byBase[base]++
		}
	}
	if byBase[20] == 0 {
		t.Fatalf("无 Web 形参的 .query( 撞车应降 UNKNOWN(20): %#v", byBase)
	}
	if byBase[50] == 0 {
		t.Fatalf("有 Web 形参的 .form.get( 应保持 WEB_REQUEST(50): %#v", byBase)
	}
}
