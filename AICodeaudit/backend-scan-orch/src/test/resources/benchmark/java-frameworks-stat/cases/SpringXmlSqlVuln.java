import org.springframework.web.servlet.mvc.SimpleFormController;
import java.sql.Connection;
import java.sql.Statement;

public class SpringXmlSqlVuln extends SimpleFormController {

    protected void onSubmit(SearchForm form, Connection connection) throws Exception {
        String keyword = form.getKeyword();
        Statement statement = connection.createStatement();
        statement.executeQuery("select * from users where name like '%" + keyword + "%'");
    }
}

class SearchForm {

    private String keyword;

    public String getKeyword() {
        return keyword;
    }

    public void setKeyword(String keyword) {
        this.keyword = keyword;
    }
}
