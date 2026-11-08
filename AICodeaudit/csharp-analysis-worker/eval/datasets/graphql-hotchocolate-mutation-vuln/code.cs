// 生成样本 csharp-generate-datasets@v1|graphql/hotchocolate-mutation-vuln|vulnerable
using System.Data.SqlClient;

public class Mutation
{
    public string RenameUser(string name)
    {
        var cmd = new SqlCommand("UPDATE users SET name='" + name + "' WHERE 1=1");
        cmd.ExecuteNonQuery();
        return "ok";
    }
}
