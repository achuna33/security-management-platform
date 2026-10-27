import org.springframework.web.servlet.mvc.SimpleFormController;

import java.sql.Connection;
import java.sql.Statement;

/**
 * 传统 XML 配置式 Spring MVC 表单控制器：以 applicationContext.xml 中
 * &lt;bean class="UserSearchFormController"&gt; 声明并由 SimpleUrlHandlerMapping
 * 映射到 /userSearch.do（类本身不带任何注解）。表单字段经 command 对象绑定。
 */
public class UserSearchFormController extends SimpleFormController {

    protected void onSubmit(UserSearchForm form, Connection connection) throws Exception {
        String keyword = form.getKeyword();
        Statement statement = connection.createStatement();
        statement.executeQuery("select * from users where name like '%" + keyword + "%'");
    }
}

class UserSearchForm {

    private String keyword;

    public String getKeyword() {
        return keyword;
    }

    public void setKeyword(String keyword) {
        this.keyword = keyword;
    }
}
