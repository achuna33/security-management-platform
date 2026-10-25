// 生成样本 csharp-generate-datasets@v1｜sqli/safe1｜safe (期望规则: csharp-sql-injection)
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Query["id"].ToString();
        var cmd = new SqlCommand("SELECT * FROM users WHERE id=@id"); cmd.Parameters.AddWithValue("@id", userInput);
        return Ok();
    }
}
