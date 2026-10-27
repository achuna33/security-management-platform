import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;

/**
 * web.xml 声明式 Servlet 参数化查询（反例）：请求参数仅进入 PreparedStatement 占位符。
 */
public class WebXmlServletSqlSafe extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response,
                         Connection connection) throws IOException {
        String id = request.getParameter("id");
        try {
            PreparedStatement statement = connection.prepareStatement("select * from users where id = ?");
            statement.setString(1, id);
            statement.executeQuery();
        } catch (Exception ignored) {
            response.sendError(500);
        }
        response.getWriter().write("done");
    }
}
