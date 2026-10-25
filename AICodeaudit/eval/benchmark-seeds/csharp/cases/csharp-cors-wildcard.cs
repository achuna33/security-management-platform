// 漏洞：配置——CORS 允许任意来源（规则外）
public class Startup {
    public void ConfigureCors(Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions options) {
        options.AddPolicy("all", p => p.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod());
    }
}
