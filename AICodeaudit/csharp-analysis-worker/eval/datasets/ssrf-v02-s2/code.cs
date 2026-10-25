// 生成样本 csharp-generate-datasets@v1｜ssrf/vuln2/src2｜vulnerable (期望规则: csharp-ssrf)
using System.Net.Http;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Headers["x-id"].ToString();
        var resp = new HttpClient().GetAsync(userInput).Result;
        return Ok();
    }
}
