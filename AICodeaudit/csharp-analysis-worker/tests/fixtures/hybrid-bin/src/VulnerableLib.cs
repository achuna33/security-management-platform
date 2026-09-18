using System.Data.SqlClient;

namespace HybridBin
{
    public static class VulnerableLib
    {
        public static void Run(string name)
        {
            var cmd = new SqlCommand("SELECT * FROM t WHERE n='" + name + "'");
            cmd.ExecuteNonQuery();
        }
    }
}
