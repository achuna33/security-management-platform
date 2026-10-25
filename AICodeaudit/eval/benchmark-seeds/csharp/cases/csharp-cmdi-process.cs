// 漏洞：命令注入——ProcessStartInfo.Arguments 拼接用户输入
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
public class ToolController : Controller {
    [HttpGet("/tool")]
    public IActionResult Run() {
        var name = Request.Query["name"];
        var psi = new ProcessStartInfo("sh", "-c "echo " + name + """);
        Process.Start(psi);
        return Ok();
    }
}
