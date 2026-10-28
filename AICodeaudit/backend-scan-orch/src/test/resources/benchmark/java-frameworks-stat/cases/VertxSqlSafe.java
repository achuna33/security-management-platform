import io.vertx.ext.web.RoutingContext;
import java.sql.Connection;
import java.sql.PreparedStatement;

public class VertxSqlSafe implements io.vertx.ext.web.Handler<RoutingContext> {

    private Connection connection;

    @Override
    public void handle(RoutingContext ctx) {
        String userId = ctx.request().getParam("userId");
        try {
            PreparedStatement statement = connection.prepareStatement("select * from users where id = ?");
            statement.setString(1, userId);
            statement.executeQuery();
        } catch (Exception ignored) {
        }
        ctx.response().end("done");
    }
}
