import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/**
 * JAX-RS 资源类：以注解声明 REST 端点，@QueryParam 绑定查询参数。
 */
@Path("/users")
public class UserResource {

    @GET
    public String find(@QueryParam("id") String id, Connection connection) throws Exception {
        PreparedStatement statement = connection.prepareStatement("select * from users where id = ?");
        statement.setString(1, id);
        ResultSet resultSet = statement.executeQuery();
        return resultSet.next() ? resultSet.getString(1) : "none";
    }
}
