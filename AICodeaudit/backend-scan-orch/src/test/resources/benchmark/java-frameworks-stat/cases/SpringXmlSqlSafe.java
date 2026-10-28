import org.springframework.web.servlet.mvc.SimpleFormController;
import java.sql.Connection;
import java.sql.PreparedStatement;

public class SpringXmlSqlSafe extends SimpleFormController {

    protected void onSubmit(QueryForm form, Connection connection) throws Exception {
        String keyword = form.getKeyword();
        PreparedStatement statement = connection.prepareStatement("select * from users where name like ?");
        statement.setString(1, "%" + keyword + "%");
        statement.executeQuery();
    }
}

class QueryForm {

    private String keyword;

    public String getKeyword() {
        return keyword;
    }

    public void setKeyword(String keyword) {
        this.keyword = keyword;
    }
}
