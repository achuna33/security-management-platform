namespace Benchmark.RoleCheck
{
    public class ConfigService
    {
        public string ApplyConfig(string config)
        {
            // Applies system-wide configuration — should require server-side role check
            return $"applied: {config}";
        }
    }
}
