import io.vertx.ext.web.RoutingContext;
import java.sql.Connection;
import java.sql.Statement;

public class VertxSqlVuln implements io.vertx.ext.web.Handler<RoutingContext> {

    private Connection connection;

    @Override
    public void handle(RoutingContext ctx) {
        String userId = ctx.request().getParam("userId");
        try {
            Statement statement = connection.createStatement();
            statement.executeQuery("select * from users where id = " + userId);
        } catch (Exception ignored) {
        }
        ctx.response().end("done");
    }
}
