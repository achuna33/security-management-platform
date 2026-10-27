package baseline.negative;

import javax.ws.rs.GET;
import javax.ws.rs.Path;

@Path("/tools")
class CommandInjectionJaxrsConstant {
    @GET
    String ping() throws Exception {
        Runtime.getRuntime().exec("ping -c 1 127.0.0.1");
        return "ok";
    }
}
