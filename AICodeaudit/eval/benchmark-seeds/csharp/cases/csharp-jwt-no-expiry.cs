// 漏洞：会话——签发 JWT 未设过期时间（规则外）
using Microsoft.AspNetCore.Mvc;
public class AuthController : Controller {
    [HttpPost("/login")]
    public IActionResult Login() {
        var claims = new[] { new System.Security.Claims.Claim("uid", Request.Form["uid"]) };
        // 缺陷：无 exp 声明，令牌永不过期
        var token = JwtSign(claims);
        return Ok(new { token });
    }
    private string JwtSign(System.Security.Claims.Claim[] c) => "stub";
}
