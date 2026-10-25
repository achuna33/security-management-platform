// 漏洞：弱哈希——MD5 用于口令摘要（规则外语义加密误用）
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;
public class AccountController : Controller {
    private readonly IDb Db;
    [HttpPost("/register")]
    public IActionResult Register() {
        var pwd = Request.Form["pwd"];
        var hash = MD5.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(pwd));
        Db.Save(hash);
        return Ok();
    }
}
