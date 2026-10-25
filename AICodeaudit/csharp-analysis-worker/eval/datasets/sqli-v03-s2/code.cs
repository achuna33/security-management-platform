// 生成样本 csharp-generate-datasets@v1｜sqli/vuln3/src2｜vulnerable (期望规则: csharp-sql-injection)
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Headers["x-id"].ToString();
        var rows = DbSet.FromSqlRaw("SELECT * FROM t WHERE id=" + userInput);
        return Ok();
    }
}
