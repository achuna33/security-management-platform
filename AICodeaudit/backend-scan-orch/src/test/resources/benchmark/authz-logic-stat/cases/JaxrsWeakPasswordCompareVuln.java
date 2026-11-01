import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;

@Path("/account")
public class JaxrsWeakPasswordCompareVuln {

    @POST
    @Path("check")
    public String check(@QueryParam("password") String password) {
        String stored = accountDao.findPassword();
        if (stored.equals(password)) {
            return "matched";
        }
        return "mismatch";
    }
}
