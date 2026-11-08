// TODO-209/J1 容器传参类目（safe1）：全常量容器跨方法（flag-off 兼容——两端皆净）
package org.owasp.benchmark.testcode;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ContainerHopSafe1 extends HttpServlet {
    private static final long serialVersionUID = 1L;

    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        response.setContentType("text/html;charset=UTF-8");
        Map<String, String> m = new HashMap<String, String>();
        m.put("a", "const1");
        m.put("b", "const2");
        runQuery(m);
    }

    private void runQuery(Map<String, String> m) throws IOException {
        try {
            java.sql.Statement st = null;
            st.execute("SELECT * FROM t WHERE a='" + m.get("a") + "' AND b='" + m.get("b") + "'");
        } catch (Exception e) {
        }
    }
}
