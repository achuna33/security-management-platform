import com.opensymphony.xwork2.ActionSupport;

/**
 * Struts2 动作：params 拦截器将同名请求参数经 setter 注入字段。
 */
public class PingAction extends ActionSupport {

    private String ip;

    public void setIp(String ip) {
        this.ip = ip;
    }

    public String getIp() {
        return ip;
    }

    public String execute() throws Exception {
        String[] command = {"/bin/bash", "-c", "ping -c 1 " + getIp()};
        Runtime runtime = Runtime.getRuntime();
        runtime.exec(command);
        return SUCCESS;
    }
}
