import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

@Path("/users")
public class JaxrsSqlSafe {

    @GET
    public String find(@QueryParam("name") String name, Connection connection) throws Exception {
        PreparedStatement statement = connection.prepareStatement("select * from users where name = ?");
        statement.setString(1, name);
        ResultSet rs = statement.executeQuery();
        return rs.next() ? rs.getString(1) : "none";
    }
}
