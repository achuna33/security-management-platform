import io.vertx.ext.web.RoutingContext;

public class VertxXssVuln implements io.vertx.ext.web.Handler<RoutingContext> {

    @Override
    public void handle(RoutingContext ctx) {
        String comment = ctx.request().getParam("comment");
        ctx.response().end("<div>" + comment + "</div>");
    }
}
