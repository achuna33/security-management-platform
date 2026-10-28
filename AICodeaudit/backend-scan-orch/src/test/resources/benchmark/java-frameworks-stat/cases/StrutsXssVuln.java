import com.opensymphony.xwork2.ActionSupport;
import org.apache.struts2.interceptor.ServletResponseAware;
import javax.servlet.http.HttpServletResponse;
import java.io.PrintWriter;

public class StrutsXssVuln extends ActionSupport implements ServletResponseAware {

    private String name;
    private HttpServletResponse response;

    public void setName(String name) {
        this.name = name;
    }

    public String getName() {
        return name;
    }

    public void setServletResponse(HttpServletResponse response) {
        this.response = response;
    }

    public String execute() throws Exception {
        PrintWriter writer = response.getWriter();
        writer.println("<h1>Welcome " + getName() + "</h1>");
        return SUCCESS;
    }
}
