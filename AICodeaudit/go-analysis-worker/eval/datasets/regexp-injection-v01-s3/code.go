package handler

// 生成样本 go-generate-datasets@v1｜regexp-injection/vuln1/src3｜vulnerable

import (
	"net/http"
	"regexp"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	ck, _ := r.Cookie("id")
	userInput := ck.Value
	re := regexp.MustCompile(userInput); _ = re.MatchString("x")
}
