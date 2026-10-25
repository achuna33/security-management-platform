// 漏洞：越权——按 id 查订单未校验归属（规则外 business-logic）
using Microsoft.AspNetCore.Mvc;
public class OrderController : Controller {
    private readonly IDb Db;
    [HttpGet("/order")]
    public IActionResult Get() {
        var uid = (int)HttpContext.Items["uid"];
        var orderId = int.Parse(Request.Query["id"]);
        // 缺陷：只按 orderId 查询，未加 user_id = uid 条件
        var order = Db.FindOrder(orderId);
        return Ok(order);
    }
}
