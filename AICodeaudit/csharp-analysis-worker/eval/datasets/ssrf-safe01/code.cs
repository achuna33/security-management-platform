// 生成样本 csharp-generate-datasets@v1｜ssrf/safe1｜safe (期望规则: csharp-ssrf)
using System.Net.Http;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Query["id"].ToString();
        var body = new HttpClient().GetStringAsync("https://api.internal.example.com/v1").Result;
        return Ok();
    }
}
