import io.vertx.ext.web.RoutingContext;

public class VertxCmdiSafe implements io.vertx.ext.web.Handler<RoutingContext> {

    @Override
    public void handle(RoutingContext ctx) {
        try {
            Runtime.getRuntime().exec("uptime");
        } catch (Exception ignored) {
        }
        ctx.response().end("done");
    }
}
