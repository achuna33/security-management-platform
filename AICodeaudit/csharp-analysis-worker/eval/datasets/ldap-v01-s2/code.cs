// 生成样本 csharp-generate-datasets@v1｜ldap/vuln1/src2｜vulnerable (期望规则: csharp-ldap-injection)
using System.DirectoryServices;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Headers["x-id"].ToString();
        var searcher = new DirectorySearcher(); searcher.Filter = "(uid=" + userInput + ")";
        return Ok();
    }
}
