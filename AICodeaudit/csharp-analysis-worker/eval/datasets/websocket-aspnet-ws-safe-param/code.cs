// 生成样本 csharp-generate-datasets@v1|websocket/aspnet-ws-safe-param|safe
using System.Data.SqlClient;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Mvc;

public class WsHandlerController : Controller
{
    [HttpGet("/ws")]
    public async System.Threading.Tasks.Task<IActionResult> Handler()
    {
        if (HttpContext.WebSockets.IsWebSocketRequest)
        {
            var ws = await HttpContext.WebSockets.AcceptWebSocketAsync();
            var buffer = new byte[1024];
            var result = await ws.ReceiveAsync(new ArraySegment<byte>(buffer), System.Threading.CancellationToken.None);
            var userInput = System.Text.Encoding.UTF8.GetString(buffer, 0, result.Count);
            var cmd = new SqlCommand("SELECT * FROM users WHERE name=@name");
            cmd.Parameters.AddWithValue("@name", userInput);
            cmd.ExecuteReader();
        }
        return Ok();
    }
}
