import org.noear.solon.annotation.Controller;
import org.noear.solon.annotation.Mapping;

@Controller
public class SolonAdminEntryNoAuthzVuln {

    @Mapping("/admin/logs")
    public String logs() {
        return "logs";
    }
}
