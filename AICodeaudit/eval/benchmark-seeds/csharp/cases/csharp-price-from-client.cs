// 漏洞：业务逻辑——订单金额取客户端值（规则外）
using Microsoft.AspNetCore.Mvc;
public class PayController : Controller {
    private readonly IDb Db;
    [HttpPost("/pay")]
    public IActionResult Pay() {
        // 缺陷：金额来自请求体，未服务端核算
        var amount = decimal.Parse(Request.Form["amount"]);
        Db.CreatePayment(amount);
        return Ok();
    }
}
