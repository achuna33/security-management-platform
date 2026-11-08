// TODO-202 Java 靶点：GraphQL safe 对照（常量 resolver，无污点链）
package org.owasp.benchmark.testcode;
import java.io.IOException;
import org.springframework.graphql.data.method.annotation.QueryMapping;

public class GraphqlHopSafe1 {
    @QueryMapping
    public String user(String name) throws IOException {
        try {
            java.sql.Statement st = null;
            st.execute("SELECT * FROM users WHERE name='const'");
        } catch (Exception e) {
        }
        return "ok";
    }
}
