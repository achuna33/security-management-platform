import com.jfinal.core.Controller;
import java.sql.Connection;
import java.sql.Statement;

public class JfinalSqlVuln extends Controller {

    private Connection connection;

    public void index() throws Exception {
        String userId = getPara("userId");
        Statement statement = connection.createStatement();
        statement.executeQuery("select * from users where id = " + userId);
        renderText("done");
    }
}
