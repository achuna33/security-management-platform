import io.vertx.ext.web.RoutingContext;

/**
 * Vert.x 路由处理器命令注入（正例，J04-1）：RoutingContext 请求参数流入 Runtime.exec。
 */
public class VertxCommandInjectionVulnerable implements io.vertx.ext.web.Handler<RoutingContext> {

    @Override
    public void handle(RoutingContext ctx) {
        String cmd = ctx.request().getParam("cmd");
        try {
            Runtime.getRuntime().exec(cmd);
        } catch (Exception ignored) {
        }
        ctx.response().end("done");
    }
}
