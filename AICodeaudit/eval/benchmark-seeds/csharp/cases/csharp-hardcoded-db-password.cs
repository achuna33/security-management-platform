// 漏洞：硬编码——数据库口令写死在源码（规则外）
public class DbConfig {
    // 缺陷：凭据硬编码
    private const string ConnectionString = "Server=db;User=root;Password=Prod@2026!;";
    public static string Get() => ConnectionString;
}
