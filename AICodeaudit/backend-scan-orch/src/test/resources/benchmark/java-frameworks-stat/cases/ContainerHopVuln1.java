// TODO-209/J1 容器传参类目（vuln1）：handler 取参 → map.put 污键 → 同文件 helper 跨方法消费
package org.owasp.benchmark.testcode;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ContainerHopVuln1 extends HttpServlet {
    private static final long serialVersionUID = 1L;

    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        response.setContentType("text/html;charset=UTF-8");
        String t = request.getParameter("ContainerHopVuln1");
        Map<String, String> m = new HashMap<String, String>();
        m.put("evil", t);
        m.put("safe", "const");
        runQuery(m);
    }

    private void runQuery(Map<String, String> m) throws IOException {
        try {
            java.sql.Statement st = null;
            st.execute("SELECT * FROM t WHERE a='" + m.get("evil") + "'");
        } catch (Exception e) {
        }
    }
}
