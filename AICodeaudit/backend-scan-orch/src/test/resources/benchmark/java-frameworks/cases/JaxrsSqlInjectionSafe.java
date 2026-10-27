import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/**
 * JAX-RS 资源参数化查询（反例）：@QueryParam 仅进入 PreparedStatement 占位符。
 */
@Path("/users")
public class JaxrsSqlInjectionSafe {

    @GET
    public String find(@QueryParam("id") String id, Connection connection) throws Exception {
        PreparedStatement statement = connection.prepareStatement("select * from users where id = ?");
        statement.setString(1, id);
        ResultSet resultSet = statement.executeQuery();
        return resultSet.next() ? resultSet.getString(1) : "none";
    }
}
