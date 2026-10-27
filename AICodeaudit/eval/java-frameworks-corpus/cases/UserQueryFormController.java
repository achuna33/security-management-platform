import org.springframework.web.servlet.mvc.SimpleFormController;

import java.sql.Connection;
import java.sql.PreparedStatement;

/**
 * 传统 XML 配置式 Spring MVC 表单控制器：以 applicationContext.xml 中
 * &lt;bean class="UserQueryFormController"&gt; 声明并由 SimpleUrlHandlerMapping
 * 映射到 /userQuery.do（类本身不带任何注解）。表单字段经 command 对象绑定。
 */
public class UserQueryFormController extends SimpleFormController {

    protected void onSubmit(UserQueryForm form, Connection connection) throws Exception {
        String keyword = form.getKeyword();
        PreparedStatement statement = connection.prepareStatement("select * from users where name like ?");
        statement.setString(1, "%" + keyword + "%");
        statement.executeQuery();
    }
}

class UserQueryForm {

    private String keyword;

    public String getKeyword() {
        return keyword;
    }

    public void setKeyword(String keyword) {
        this.keyword = keyword;
    }
}
