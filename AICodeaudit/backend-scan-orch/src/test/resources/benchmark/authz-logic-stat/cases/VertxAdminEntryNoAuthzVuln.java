import io.vertx.ext.web.RoutingContext;

public class VertxAdminEntryNoAuthzVuln {

    public void handleAdminPanel(RoutingContext ctx) {
        ctx.response().end("panel");
    }
}
