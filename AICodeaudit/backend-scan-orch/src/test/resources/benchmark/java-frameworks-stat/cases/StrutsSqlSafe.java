import com.opensymphony.xwork2.ActionSupport;
import java.sql.Connection;
import java.sql.PreparedStatement;

public class StrutsSqlSafe extends ActionSupport {

    private String keyword;
    private Connection connection;

    public void setKeyword(String keyword) {
        this.keyword = keyword;
    }

    public String getKeyword() {
        return keyword;
    }

    public String execute() throws Exception {
        PreparedStatement statement = connection.prepareStatement("select * from products where name like ?");
        statement.setString(1, "%" + getKeyword() + "%");
        statement.executeQuery();
        return SUCCESS;
    }
}
