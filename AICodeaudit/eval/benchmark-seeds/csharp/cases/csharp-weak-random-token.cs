// 漏洞：弱随机——System.Random 生成会话令牌（规则外）
using Microsoft.AspNetCore.Mvc;
public class TokenController : Controller {
    [HttpGet("/token")]
    public IActionResult Issue() {
        var rng = new System.Random();
        var token = rng.Next(100000, 999999).ToString();
        return Ok(new { token });
    }
}
