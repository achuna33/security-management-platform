// 漏洞：XSS——用户输入未编码直写响应
using Microsoft.AspNetCore.Mvc;
public class HelloController : Controller {
    [HttpGet("/hello")]
    public void Hello() {
        var name = Request.Query["name"];
        Response.WriteAsync("<p>" + name + "</p>");
    }
}
