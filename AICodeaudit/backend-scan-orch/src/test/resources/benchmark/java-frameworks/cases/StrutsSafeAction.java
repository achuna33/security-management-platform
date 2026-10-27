import com.opensymphony.xwork2.ActionSupport;

/**
 * Struts2 动作常量命令（反例）：execute 使用固定目标，不消费请求参数。
 */
public class StrutsSafeAction extends ActionSupport {

    public String execute() throws Exception {
        Runtime.getRuntime().exec("ping -c 1 127.0.0.1");
        return SUCCESS;
    }
}
