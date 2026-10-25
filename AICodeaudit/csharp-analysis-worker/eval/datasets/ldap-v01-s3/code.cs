// 生成样本 csharp-generate-datasets@v1｜ldap/vuln1/src3｜vulnerable (期望规则: csharp-ldap-injection)
using System.DirectoryServices;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Cookies["c"].ToString();
        var searcher = new DirectorySearcher(); searcher.Filter = "(uid=" + userInput + ")";
        return Ok();
    }
}
