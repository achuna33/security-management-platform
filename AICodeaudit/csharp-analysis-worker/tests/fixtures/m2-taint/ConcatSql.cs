using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class ConcatSqlController : Controller
{
    public void Run()
    {
        var name = Request.Query["name"];
        var sql = "SELECT * FROM users WHERE name = '" + name + "'";
        var cmd = new SqlCommand(sql);
        cmd.ExecuteNonQuery();
    }
}
