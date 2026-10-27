import io.vertx.ext.web.RoutingContext;

/**
 * Vert.x Web 路由处理器：经 router.route() 注册，RoutingContext 承载请求上下文。
 */
public class CommandRouteHandler implements io.vertx.ext.web.Handler<RoutingContext> {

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
