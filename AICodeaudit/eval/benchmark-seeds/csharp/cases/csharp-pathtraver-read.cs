// 漏洞：路径穿越——用户输入拼接文件路径
using System.IO;
using Microsoft.AspNetCore.Mvc;
public class FileController : Controller {
    [HttpGet("/file")]
    public IActionResult Read() {
        var name = Request.Query["name"];
        var content = System.IO.File.ReadAllText("/data/" + name);
        return Content(content);
    }
}
