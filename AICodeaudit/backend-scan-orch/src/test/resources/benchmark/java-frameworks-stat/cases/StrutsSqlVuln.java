import com.opensymphony.xwork2.ActionSupport;
import java.sql.Connection;
import java.sql.Statement;

public class StrutsSqlVuln extends ActionSupport {

    private String keyword;
    private Connection connection;

    public void setKeyword(String keyword) {
        this.keyword = keyword;
    }

    public String getKeyword() {
        return keyword;
    }

    public String execute() throws Exception {
        Statement statement = connection.createStatement();
        statement.executeQuery("select * from products where name like '%" + getKeyword() + "%'");
        return SUCCESS;
    }
}
