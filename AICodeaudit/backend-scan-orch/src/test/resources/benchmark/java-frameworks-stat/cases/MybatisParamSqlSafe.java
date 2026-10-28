import org.apache.ibatis.annotations.Param;
import java.sql.Connection;
import java.sql.Statement;

public class MybatisParamSqlSafe {

    public void query(@Param("name") String name, Connection connection) throws Exception {
        Statement statement = connection.createStatement();
        statement.executeQuery("select * from users where name = 'known'");
    }
}
