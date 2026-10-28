import com.opensymphony.xwork2.ActionSupport;

public class StrutsCmdiVuln extends ActionSupport {

    private String ip;

    public void setIp(String ip) {
        this.ip = ip;
    }

    public String getIp() {
        return ip;
    }

    public String execute() throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + getIp());
        return SUCCESS;
    }
}
