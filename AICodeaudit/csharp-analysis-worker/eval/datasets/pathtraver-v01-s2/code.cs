// 生成样本 csharp-generate-datasets@v1｜pathtraver/vuln1/src2｜vulnerable (期望规则: csharp-path-traversal)
using System.IO;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Headers["x-id"].ToString();
        var content = File.ReadAllText("/data/" + userInput);
        return Ok();
    }
}
