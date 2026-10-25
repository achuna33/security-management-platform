// 生成样本 csharp-generate-datasets@v1｜pathtraver/safe1｜safe (期望规则: csharp-path-traversal)
using System.IO;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Query["id"].ToString();
        var content = File.ReadAllText("/data/static/" + Path.GetFileName(userInput));
        return Ok();
    }
}
