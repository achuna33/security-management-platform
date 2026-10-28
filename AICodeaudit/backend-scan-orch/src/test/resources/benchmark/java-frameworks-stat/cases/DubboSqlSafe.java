import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

public class DubboSqlSafe implements DemoService {

    public String sayHello(String name) throws Exception {
        Connection connection = DemoDataSource.getConnection();
        PreparedStatement statement = connection
                .prepareStatement("select * from user where name = ?");
        statement.setString(1, name);
        ResultSet resultSet = statement.executeQuery();
        return resultSet.next() ? "hello " + resultSet.getString(2) : "hello " + name;
    }
}
