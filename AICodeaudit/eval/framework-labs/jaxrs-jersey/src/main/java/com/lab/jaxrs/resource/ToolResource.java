package com.lab.jaxrs.resource;

import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.QueryParam;
import javax.ws.rs.core.MediaType;

/**
 * 漏洞（命令注入）：JAX-RS 资源 @QueryParam 绑定参数拼接进 Runtime.exec。
 * 期望命中：COMMAND_INJECTION。
 */
@Path("/tools")
@Produces(MediaType.TEXT_PLAIN)
public class ToolResource {

    @GET
    @Path("/ping")
    public String ping(@QueryParam("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
