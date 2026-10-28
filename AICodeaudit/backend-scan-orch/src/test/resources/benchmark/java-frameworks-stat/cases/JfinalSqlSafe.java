import com.jfinal.core.Controller;
import java.sql.Connection;
import java.sql.PreparedStatement;

public class JfinalSqlSafe extends Controller {

    private Connection connection;

    public void index() throws Exception {
        String userId = getPara("userId");
        PreparedStatement statement = connection.prepareStatement("select * from users where id = ?");
        statement.setString(1, userId);
        statement.executeQuery();
        renderText("done");
    }
}
