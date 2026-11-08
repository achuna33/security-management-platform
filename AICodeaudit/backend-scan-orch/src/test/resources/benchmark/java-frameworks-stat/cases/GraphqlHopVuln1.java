// TODO-202 Java 靶点：GraphQL resolver 参数源形态（@QueryMapping 参数 → sink）
package org.owasp.benchmark.testcode;
import java.io.IOException;
import org.springframework.graphql.data.method.annotation.QueryMapping;

public class GraphqlHopVuln1 {
    @QueryMapping
    public String user(String name) throws IOException {
        try {
            java.sql.Statement st = null;
            st.execute("SELECT * FROM users WHERE name='" + name + "'");
        } catch (Exception e) {
        }
        return "ok";
    }
}
