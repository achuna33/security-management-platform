import java.sql.Connection;
import java.sql.Statement;
import java.sql.ResultSet;

public class DubboSqlVuln implements DemoService {

    public String sayHello(String name) throws Exception {
        Connection connection = DemoDataSource.getConnection();
        Statement statement = connection.createStatement();
        ResultSet resultSet = statement
                .executeQuery("select * from user where name = '" + name + "'");
        return resultSet.next() ? "hello " + resultSet.getString(2) : "hello " + name;
    }
}
