// 漏洞：SQL 注入——SqlCommand 直接拼接用户输入
using Microsoft.AspNetCore.Mvc;
public class UserController : Controller {
    private readonly IDb Db;
    [HttpGet("/user")]
    public IActionResult Get() {
        var id = Request.Query["id"];
        var cmd = new SqlCommand("SELECT * FROM users WHERE id='" + id + "'");
        return Ok(Db.Query(cmd));
    }
}
