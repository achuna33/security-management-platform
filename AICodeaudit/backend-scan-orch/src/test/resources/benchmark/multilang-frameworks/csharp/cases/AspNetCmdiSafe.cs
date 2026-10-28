using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class ToolController : Controller
{
    [HttpGet("/tools/ping")]
    public string Ping([FromQuery] string host)
    {
        var process = Process.Start("ping", "-c 1 127.0.0.1");
        return "started";
    }
}
