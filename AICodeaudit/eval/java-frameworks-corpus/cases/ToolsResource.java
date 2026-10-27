import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;

/**
 * JAX-RS 资源类：以注解声明 REST 端点，@QueryParam 绑定查询参数。
 */
@Path("/tools")
public class ToolsResource {

    @GET
    @Path("/ping")
    public String ping(@QueryParam("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
