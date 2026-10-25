package handler

// 生成样本 go-generate-datasets@v1｜regexp-injection/vuln1/src1｜vulnerable

import (
	"net/http"
	"regexp"
	_ "embed"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	userInput := r.PostFormValue("id")
	re := regexp.MustCompile(userInput); _ = re.MatchString("x")
}
