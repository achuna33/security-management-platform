package com.lab.jaxrs.resource;

import javax.ws.rs.Consumes;
import javax.ws.rs.FormParam;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.core.MediaType;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * 漏洞（SQL 注入）：JAX-RS 表单参数拼接进 Statement.executeQuery。
 * 期望命中：SQL_INJECTION。
 */
@Path("/users")
public class UserResource {

    @POST
    @Path("/search")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public String search(@FormParam("keyword") String keyword) throws Exception {
        Connection connection = DriverManager.getConnection("jdbc:mysql://localhost/lab");
        Statement statement = connection.createStatement();
        ResultSet rs = statement.executeQuery(
                "select * from users where name like '%" + keyword + "%'");
        return rs.next() ? rs.getString(2) : "none";
    }
}
