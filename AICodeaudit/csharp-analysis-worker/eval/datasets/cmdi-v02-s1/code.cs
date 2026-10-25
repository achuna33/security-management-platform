// 生成样本 csharp-generate-datasets@v1｜cmdi/vuln2/src1｜vulnerable (期望规则: csharp-command-injection)
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Form["id"].ToString();
        var psi = new ProcessStartInfo { FileName = userInput }; Process.Start(psi);
        return Ok();
    }
}
