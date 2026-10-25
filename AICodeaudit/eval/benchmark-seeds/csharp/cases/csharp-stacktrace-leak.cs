// 漏洞：配置——异常堆栈直出响应（规则外）
using Microsoft.AspNetCore.Mvc;
public class ErrorController : Controller {
    [HttpGet("/error")]
    public IActionResult Error() {
        try { Risky(); return Ok(); }
        catch (System.Exception ex) {
            // 缺陷：内部异常细节返回客户端
            return Content(ex.ToString());
        }
    }
    private void Risky() => throw new System.InvalidOperationException("boom");
}
