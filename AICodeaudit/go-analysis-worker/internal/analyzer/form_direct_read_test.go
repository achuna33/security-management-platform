package analyzer

import "testing"

// TODO-204/G1：r.Form/r.PostForm 字段直读方法形态（.form.get(/.postform.get(）——
// 与 .FormValue 语义同族，此前只有 .FormValue( 方法指示形态，字段直读漏判。
func TestFormDirectReadMethodFormsAreWebSources(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2form\n\ngo 1.22\n",
		"main.go": `package v2form

import (
	"database/sql"
	"net/http"
)

func Handler(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	v1 := r.Form.Get("id")
	v2 := r.PostForm.Get("name")
	_, _ = db.Exec("SELECT * FROM t WHERE a='" + v1 + "' AND b='" + v2 + "'")
	_ = w
}
`,
	}, nil)
	if len(result.Findings) == 0 {
		t.Fatalf("form direct-read should reach sink")
	}
	f := result.Findings[0]
	if base, _ := f.ScoreBreakdown["basePercent"].(int); base != 50 {
		t.Fatalf("basePercent=%v want 50 (WEB_REQUEST 档)", base)
	}
}
