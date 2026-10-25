// 生成样本 csharp-generate-datasets@v1｜cmdi/vuln1/src3｜vulnerable (期望规则: csharp-command-injection)
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Cookies["c"].ToString();
        Process.Start("sh", "-c \"echo " + userInput + "\"");
        return Ok();
    }
}
