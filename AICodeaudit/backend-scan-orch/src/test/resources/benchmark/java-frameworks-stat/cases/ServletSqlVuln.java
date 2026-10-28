import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.Connection;
import java.sql.Statement;

public class ServletSqlVuln extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response,
                         Connection connection) throws IOException {
        String userId = request.getParameter("userId");
        Statement statement = connection.createStatement();
        statement.executeQuery("select * from users where id = " + userId);
        response.getWriter().write("done");
    }
}
