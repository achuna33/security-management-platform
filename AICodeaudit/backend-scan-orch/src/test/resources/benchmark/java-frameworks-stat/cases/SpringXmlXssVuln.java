import org.springframework.web.servlet.mvc.SimpleFormController;
import javax.servlet.http.HttpServletResponse;
import java.io.PrintWriter;

public class SpringXmlXssVuln extends SimpleFormController {

    protected void onSubmit(GreetForm form, HttpServletResponse response) throws Exception {
        String name = form.getName();
        PrintWriter writer = response.getWriter();
        writer.println("<h1>Welcome " + name + "</h1>");
    }
}

class GreetForm {

    private String name;

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }
}
