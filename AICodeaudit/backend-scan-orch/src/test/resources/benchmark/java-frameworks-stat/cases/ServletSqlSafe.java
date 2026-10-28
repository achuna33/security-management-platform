import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;

public class ServletSqlSafe extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response,
                         Connection connection) throws IOException {
        String userId = request.getParameter("userId");
        try {
            PreparedStatement statement = connection.prepareStatement("select * from users where id = ?");
            statement.setString(1, userId);
            statement.executeQuery();
        } catch (Exception ignored) {
        }
        response.getWriter().write("done");
    }
}
