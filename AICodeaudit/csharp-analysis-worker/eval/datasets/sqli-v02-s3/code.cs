// 生成样本 csharp-generate-datasets@v1｜sqli/vuln2/src3｜vulnerable (期望规则: csharp-sql-injection)
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Cookies["c"].ToString();
        var cmd2 = new SqlCommand(); cmd2.CommandText = "SELECT * FROM t WHERE k='" + userInput + "'";
        return Ok();
    }
}
