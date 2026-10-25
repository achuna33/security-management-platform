// 生成样本 csharp-generate-datasets@v1｜pathtraver/vuln2/src3｜vulnerable (期望规则: csharp-path-traversal)
using System.IO;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Cookies["c"].ToString();
        var stream = File.Open(userInput, FileMode.Open);
        return Ok();
    }
}
