// 漏洞：SSRF——HttpClient 请求用户控 URL
using System.Net.Http;
using Microsoft.AspNetCore.Mvc;
public class ProxyController : Controller {
    [HttpGet("/proxy")]
    public IActionResult Fetch() {
        var url = Request.Query["url"];
        var body = new HttpClient().GetStringAsync(url).Result;
        return Content(body);
    }
}
