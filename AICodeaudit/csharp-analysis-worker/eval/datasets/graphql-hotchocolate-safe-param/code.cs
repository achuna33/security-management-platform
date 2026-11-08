// 生成样本 csharp-generate-datasets@v1|graphql/hotchocolate-safe-param|safe
using System.Data.SqlClient;

public class Query
{
    public string GetUser(string name)
    {
        var cmd = new SqlCommand("SELECT * FROM users WHERE name=@name");
        cmd.Parameters.AddWithValue("@name", name);
        cmd.ExecuteReader();
        return "ok";
    }
}
