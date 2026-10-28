import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;

@Path("/tools")
public class JaxrsCmdiVuln {

    @GET
    @Path("/ping")
    public String ping(@QueryParam("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
