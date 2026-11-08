// 生成样本 csharp-generate-datasets@v1|grpc/grpc-safe-param|safe
using System.Data.SqlClient;
using Grpc.Core;
using Microsoft.AspNetCore.Mvc;

public class ItemService : Item.ItemBase
{
    public override System.Threading.Tasks.Task<ItemReply> GetItem(GetItemRequest request, ServerCallContext context)
    {
        var cmd = new SqlCommand("SELECT * FROM items WHERE id=@id");
        cmd.Parameters.AddWithValue("@id", request.ItemId);
        cmd.ExecuteReader();
        return System.Threading.Tasks.Task.FromResult(new ItemReply());
    }
}
