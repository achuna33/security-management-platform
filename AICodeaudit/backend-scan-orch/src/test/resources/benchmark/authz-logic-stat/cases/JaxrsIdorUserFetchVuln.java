import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.PathParam;

@Path("/users")
public class JaxrsIdorUserFetchVuln {

    @GET
    @Path("{uid}")
    public User lookup(@PathParam("uid") Long uid) {
        return userService.getUserById(uid);
    }
}
