package client
// 漏洞：TLS 校验关闭——InsecureSkipVerify=true 中间人可窃听（规则外 semantic-crypto）
import ("crypto/tls"; "net/http")
func InsecureClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
}
