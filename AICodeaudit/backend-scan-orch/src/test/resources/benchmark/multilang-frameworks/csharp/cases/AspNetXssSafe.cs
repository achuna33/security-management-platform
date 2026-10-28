using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

public class GreetController : Controller
{
    [HttpGet("/greet")]
    public async Task Greet([FromQuery] string name)
    {
        await Response.WriteAsync("<h1>Hello " + System.Net.WebUtility.HtmlEncode(name) + "</h1>");
    }
}
