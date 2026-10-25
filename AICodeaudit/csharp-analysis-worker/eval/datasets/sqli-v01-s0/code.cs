// 生成样本 csharp-generate-datasets@v1｜sqli/vuln1/src0｜vulnerable (期望规则: csharp-sql-injection)
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Query["id"].ToString();
        var cmd = new SqlCommand("SELECT * FROM users WHERE id='" + userInput + "'"); var r = cmd.ExecuteReader();
        return Ok();
    }
}
