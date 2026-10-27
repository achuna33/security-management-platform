import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * Dubbo 服务提供者实现：由 dubbo-provider.xml 中
 * &lt;dubbo:service interface="DemoService" ref="demoService"/&gt; 暴露为 RPC 服务，
 * sayHello 的形参来自远端消费者调用。
 */
public class DemoServiceImpl implements DemoService {

    public String sayHello(String name) throws Exception {
        Connection connection = DemoDataSource.getConnection();
        Statement statement = connection.createStatement();
        ResultSet resultSet = statement
                .executeQuery("select * from user where name = '" + name + "'");
        return resultSet.next() ? "hello " + resultSet.getString(2) : "hello " + name;
    }
}
