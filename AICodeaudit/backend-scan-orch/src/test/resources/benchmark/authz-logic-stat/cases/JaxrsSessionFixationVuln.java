import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.FormParam;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.Response;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

@Path("/auth")
public class JaxrsSessionFixationVuln {

    @POST
    @Path("signin")
    public Response signin(@FormParam("username") String username, @Context HttpServletRequest request) {
        HttpSession session = request.getSession();
        session.setAttribute("user", username);
        return Response.ok("welcome").build();
    }
}
