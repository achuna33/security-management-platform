import org.noear.solon.annotation.Controller;
import org.noear.solon.annotation.Mapping;
import org.noear.solon.annotation.Param;
import java.sql.Connection;
import java.sql.PreparedStatement;

@Controller
public class SolonSqlSafe {

    private Connection connection;

    @Mapping("/users")
    public String find(@Param("name") String name) throws Exception {
        PreparedStatement statement = connection.prepareStatement("select * from users where name = ?");
        statement.setString(1, name);
        statement.executeQuery();
        return "done";
    }
}
