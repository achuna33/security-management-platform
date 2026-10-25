// 生成样本 csharp-generate-datasets@v1｜xss/vuln2/src2｜vulnerable (期望规则: csharp-xss)
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Headers["x-id"].ToString();
        ViewBag.Body = Html.Raw(userInput);
        return Ok();
    }
}
