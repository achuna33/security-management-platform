public class ReportController
{
    public void Run(HttpRequest request)
    {
        var sql = "SELECT * FROM t WHERE a = '" + request.Query["a"] + "'";
        var cmd = new SqlCommand(sql);
        cmd.ExecuteNonQuery();
    }
}
