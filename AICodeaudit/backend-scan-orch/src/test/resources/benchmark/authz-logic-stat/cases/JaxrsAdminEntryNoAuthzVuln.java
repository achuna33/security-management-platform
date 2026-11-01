import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;

@Path("/admin")
public class JaxrsAdminEntryNoAuthzVuln {

    @GET
    @Path("audit-logs")
    @Produces("text/plain")
    public String exportAdminLogs() {
        return "line1\nline2";
    }
}
