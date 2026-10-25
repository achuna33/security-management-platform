// 漏洞：配置——会话 Cookie 未设 Secure/HttpOnly（规则外）
using Microsoft.AspNetCore.Http;
public class SessionSetup {
    public void Configure() {
        var options = new CookieOptions {
            // 缺陷：未设 Secure = true / HttpOnly = true
            Path = "/"
        };
    }
}
