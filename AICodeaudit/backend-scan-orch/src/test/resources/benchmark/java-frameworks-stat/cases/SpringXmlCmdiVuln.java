import org.springframework.web.servlet.mvc.SimpleFormController;

public class SpringXmlCmdiVuln extends SimpleFormController {

    protected void onSubmit(DiagForm form) throws Exception {
        String host = form.getHost();
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }
}

class DiagForm {

    private String host;

    public String getHost() {
        return host;
    }

    public void setHost(String host) {
        this.host = host;
    }
}
