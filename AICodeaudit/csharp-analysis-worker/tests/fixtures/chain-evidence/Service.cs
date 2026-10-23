public class UserService
{
    public void Find(string keyword)
    {
        var sql = "SELECT * FROM users WHERE name = '" + keyword + "'";
        var cmd = new SqlCommand(sql);
        cmd.ExecuteNonQuery();
    }
}
