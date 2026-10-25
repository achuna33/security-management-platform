// 生成样本 csharp-generate-datasets@v1｜xss/safe1｜safe (期望规则: csharp-xss)
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Query["id"].ToString();
        Response.WriteAsync("<p>" + HttpUtility.HtmlEncode(userInput) + "</p>");
        return Ok();
    }
}
