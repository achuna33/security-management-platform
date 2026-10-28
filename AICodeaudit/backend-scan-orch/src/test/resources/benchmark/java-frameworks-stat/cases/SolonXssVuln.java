import org.noear.solon.annotation.Controller;
import org.noear.solon.annotation.Mapping;
import org.noear.solon.annotation.Param;
import java.io.PrintWriter;
import java.io.StringWriter;

@Controller
public class SolonXssVuln {

    @Mapping("/greet")
    public String greet(@Param("name") String name) throws Exception {
        StringWriter buffer = new StringWriter();
        PrintWriter writer = new PrintWriter(buffer);
        writer.println("<h1>Hello " + name + "</h1>");
        return buffer.toString();
    }
}
