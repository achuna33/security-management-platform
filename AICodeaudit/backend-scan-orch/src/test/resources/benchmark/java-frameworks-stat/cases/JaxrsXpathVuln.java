import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;

@Path("/lookup")
public class JaxrsXpathVuln {

    @GET
    public String lookup(@QueryParam("user") String user) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        return xpath.evaluate("/users/user[name='" + user + "']/role", document());
    }

    private Object document() {
        return new Object();
    }
}
