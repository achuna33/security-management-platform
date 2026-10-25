// safe：SqlParameter 参数化——污点不进 SQL 文本
using Microsoft.AspNetCore.Mvc;
public class UserController : Controller {
    private readonly IDb Db;
    [HttpGet("/user")]
    public IActionResult Get() {
        var id = Request.Query["id"];
        var cmd = new SqlCommand("SELECT * FROM users WHERE id=@id");
        cmd.Parameters.AddWithValue("@id", id);
        return Ok(Db.Query(cmd));
    }
}
