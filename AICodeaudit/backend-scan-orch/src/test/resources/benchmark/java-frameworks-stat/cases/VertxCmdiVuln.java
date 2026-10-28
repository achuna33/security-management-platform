import io.vertx.ext.web.RoutingContext;

public class VertxCmdiVuln implements io.vertx.ext.web.Handler<RoutingContext> {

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
