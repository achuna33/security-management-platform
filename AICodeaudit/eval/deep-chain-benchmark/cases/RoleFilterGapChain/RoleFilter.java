package com.benchmark.rolefilter;

import javax.ws.rs.container.ContainerRequestContext;
import javax.ws.rs.container.ContainerRequestFilter;
import javax.ws.rs.core.Response;
import java.io.IOException;

public class RoleFilter implements ContainerRequestFilter {

    @Override
    public void filter(ContainerRequestContext ctx) throws IOException {
        String method = ctx.getMethod();
        // 只拦截 GET 请求——PUT/DELETE 写操作不在过滤范围内
        if ("GET".equalsIgnoreCase(method)) {
            String role = ctx.getHeaderString("X-Role");
            if (!"admin".equals(role)) {
                ctx.abortWith(Response.status(Response.Status.FORBIDDEN).build());
            }
        }
    }
}
