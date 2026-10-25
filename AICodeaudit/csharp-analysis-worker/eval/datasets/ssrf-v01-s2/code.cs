// 生成样本 csharp-generate-datasets@v1｜ssrf/vuln1/src2｜vulnerable (期望规则: csharp-ssrf)
using System.Net.Http;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Headers["x-id"].ToString();
        var body = new HttpClient().GetStringAsync(userInput).Result;
        return Ok();
    }
}
