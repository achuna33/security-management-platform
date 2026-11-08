// TODO-209/J1 容器传参类目（vuln2）：list 位序形态——add(常量)+add(污点) → helper 消费位 1
package org.owasp.benchmark.testcode;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ContainerHopVuln2 extends HttpServlet {
    private static final long serialVersionUID = 1L;

    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        response.setContentType("text/html;charset=UTF-8");
        String t = request.getParameter("ContainerHopVuln2");
        List<String> l = new ArrayList<String>();
        l.add("safe");
        l.add(t);
        runQuery(l);
    }

    private void runQuery(List<String> l) throws IOException {
        try {
            java.sql.Statement st = null;
            st.execute("SELECT * FROM t WHERE a='" + l.get(1) + "'");
        } catch (Exception e) {
        }
    }
}
