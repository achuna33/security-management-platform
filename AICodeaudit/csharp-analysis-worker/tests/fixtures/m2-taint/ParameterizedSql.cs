using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class ParameterizedSqlController : Controller
{
    public void Run()
    {
        var name = Request.Query["name"];
        var cmd = new SqlCommand("SELECT * FROM users WHERE name = @name");
        cmd.Parameters.Add(new SqlParameter("@name", name));
        cmd.ExecuteNonQuery();
    }
}
