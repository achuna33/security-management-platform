import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;

@Path("/tools")
public class JaxrsCmdiSafe {

    @GET
    @Path("/ping")
    public String ping(@QueryParam("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 127.0.0.1");
        return "ok";
    }
}
