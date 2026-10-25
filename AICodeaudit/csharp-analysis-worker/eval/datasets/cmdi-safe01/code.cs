// 生成样本 csharp-generate-datasets@v1｜cmdi/safe1｜safe (期望规则: csharp-command-injection)
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Query["id"].ToString();
        var psiSafe = new ProcessStartInfo("ls"); psiSafe.ArgumentList.Add(userInput); Process.Start(psiSafe);
        return Ok();
    }
}
