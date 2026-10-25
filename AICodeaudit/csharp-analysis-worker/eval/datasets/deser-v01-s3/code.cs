// 生成样本 csharp-generate-datasets@v1｜deser/vuln1/src3｜vulnerable (期望规则: csharp-insecure-deserialization)
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : Controller
{
    [HttpGet("/t")]
    public IActionResult Handler()
    {
        var userInput = Request.Cookies["c"].ToString();
        var ms = new MemoryStream(Encoding.UTF8.GetBytes(userInput)); var obj = new BinaryFormatter().Deserialize(ms);
        return Ok();
    }
}
