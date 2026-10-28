using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class UserController : Controller
{
    private readonly SqlConnection connection = new SqlConnection("...");

    [HttpGet("/users")]
    public string Find([FromQuery] string name)
    {
        var command = new SqlCommand("select * from users where name = @name", connection);
        command.Parameters.AddWithValue("@name", name);
        command.ExecuteReader();
        return "done";
    }
}
