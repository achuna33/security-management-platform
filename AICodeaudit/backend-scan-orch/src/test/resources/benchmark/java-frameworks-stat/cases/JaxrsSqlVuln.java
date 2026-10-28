import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;
import java.sql.Connection;
import java.sql.Statement;
import java.sql.ResultSet;

@Path("/users")
public class JaxrsSqlVuln {

    @GET
    public String find(@QueryParam("name") String name, Connection connection) throws Exception {
        Statement statement = connection.createStatement();
        ResultSet rs = statement.executeQuery("select * from users where name = '" + name + "'");
        return rs.next() ? rs.getString(1) : "none";
    }
}
