// 生成样本 csharp-generate-datasets@v1｜cmdi/vuln1/src2｜vulnerable (期望规则: csharp-command-injection)
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Headers["x-id"].ToString();
        Process.Start("sh", "-c \"echo " + userInput + "\"");
        return Ok();
    }
}
