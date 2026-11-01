import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;

@Path("/panel")
public class JaxrsRoleParamTrustVuln {

    @GET
    public String panel(@QueryParam("role") String role) {
        if ("admin".equals(role)) {
            return "admin-panel";
        }
        return "panel";
    }
}
