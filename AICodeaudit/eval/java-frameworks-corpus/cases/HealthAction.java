import com.opensymphony.xwork2.ActionSupport;

/**
 * Struts2 动作：params 拦截器将同名请求参数经 setter 注入字段。
 */
public class HealthAction extends ActionSupport {

    public String execute() throws Exception {
        Runtime.getRuntime().exec("ping -c 1 127.0.0.1");
        return SUCCESS;
    }
}
