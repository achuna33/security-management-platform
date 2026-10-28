import org.noear.solon.annotation.Controller;
import org.noear.solon.annotation.Mapping;
import org.noear.solon.annotation.Param;
import java.sql.Connection;
import java.sql.Statement;

@Controller
public class SolonSqlVuln {

    private Connection connection;

    @Mapping("/users")
    public String find(@Param("name") String name) throws Exception {
        Statement statement = connection.createStatement();
        statement.executeQuery("select * from users where name = '" + name + "'");
        return "done";
    }
}
