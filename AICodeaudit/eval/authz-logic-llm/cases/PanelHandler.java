import io.vertx.ext.web.RoutingContext;

public class PanelHandler {

    public void handleAdminPanel(RoutingContext ctx) {
        ctx.response().end("panel");
    }
}
