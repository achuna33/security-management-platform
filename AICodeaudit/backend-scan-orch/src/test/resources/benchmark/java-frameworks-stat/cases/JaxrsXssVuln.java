import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;
import javax.ws.rs.core.Context;
import javax.servlet.http.HttpServletResponse;
import java.io.PrintWriter;

@Path("/greet")
public class JaxrsXssVuln {

    @GET
    public void greet(@QueryParam("name") String name, @Context HttpServletResponse response) throws Exception {
        PrintWriter writer = response.getWriter();
        writer.println("<h1>Hello " + name + "</h1>");
    }
}
