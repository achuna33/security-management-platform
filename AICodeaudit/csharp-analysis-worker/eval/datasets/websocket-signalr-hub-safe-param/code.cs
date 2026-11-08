// 生成样本 csharp-generate-datasets@v1|websocket/signalr-hub-safe-param|safe
using System.Data.SqlClient;
using Microsoft.AspNetCore.SignalR;

public class ChatHub : Hub
{
    public async System.Threading.Tasks.Task Send(string message)
    {
        var cmd = new SqlCommand("SELECT * FROM messages WHERE body=@body");
        cmd.Parameters.AddWithValue("@body", message);
        cmd.ExecuteReader();
        await Clients.All.SendAsync("done", "ok");
    }
}
