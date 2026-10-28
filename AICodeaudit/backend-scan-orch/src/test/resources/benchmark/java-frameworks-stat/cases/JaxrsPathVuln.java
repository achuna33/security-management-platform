import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;
import java.io.FileInputStream;

@Path("/files")
public class JaxrsPathVuln {

    @GET
    public byte[] read(@QueryParam("path") String path) throws Exception {
        FileInputStream input = new FileInputStream("/data/" + path);
        byte[] buffer = new byte[4096];
        input.read(buffer);
        input.close();
        return buffer;
    }
}
