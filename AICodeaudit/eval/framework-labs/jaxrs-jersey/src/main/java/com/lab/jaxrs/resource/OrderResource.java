package com.lab.jaxrs.resource;

import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.PathParam;
import javax.ws.rs.Produces;
import javax.ws.rs.QueryParam;
import javax.ws.rs.core.MediaType;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/**
 * 对照（安全）：@PathParam/@QueryParam 仅进入 PreparedStatement 占位符。
 * 期望：不报 SQL_INJECTION。
 */
@Path("/orders")
@Produces(MediaType.APPLICATION_JSON)
public class OrderResource {

    @GET
    @Path("/{id}")
    public String find(@PathParam("id") String id,
                       @QueryParam("verbose") String verbose) throws Exception {
        Connection connection = DriverManager.getConnection("jdbc:mysql://localhost/lab");
        PreparedStatement statement = connection.prepareStatement(
                "select * from orders where id = ?");
        statement.setString(1, id);
        ResultSet rs = statement.executeQuery();
        return rs.next() ? rs.getString(2) : "none";
    }
}
