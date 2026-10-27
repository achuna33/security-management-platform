package baseline.positive;

import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;

@Path("/tools")
class CommandInjectionJaxrs {
    @GET
    String ping(@QueryParam("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
