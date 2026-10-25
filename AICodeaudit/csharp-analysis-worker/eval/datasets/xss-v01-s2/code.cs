// 生成样本 csharp-generate-datasets@v1｜xss/vuln1/src2｜vulnerable (期望规则: csharp-xss)
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Headers["x-id"].ToString();
        Response.WriteAsync("<p>" + userInput + "</p>");
        return Ok();
    }
}
