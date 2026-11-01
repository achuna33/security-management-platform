import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;
import java.util.List;

@Path("/users")
public class JaxrsSensitiveUserListVuln {

    @GET
    @Path("all")
    @Produces(MediaType.APPLICATION_JSON)
    public List<User> dump() {
        return userService.getAllUsers();
    }
}
