import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;

/**
 * JAX-RS 资源命令注入（正例）：@QueryParam 绑定参数拼接进 Runtime.exec。
 */
@Path("/tools")
public class JaxrsCommandInjectionVulnerable {

    @GET
    @Path("/ping")
    public String ping(@QueryParam("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
