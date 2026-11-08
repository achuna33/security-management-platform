// TODO-202 Java 靶点：WebSocket safe 对照（常量消息处理，无污点链）
package org.owasp.benchmark.testcode;
import java.io.IOException;
import javax.websocket.OnMessage;
import javax.websocket.server.ServerEndpoint;

@ServerEndpoint("/ws/safe")
public class WsHopSafe1 {
    @OnMessage
    public String onMessage(String message) throws IOException {
        try {
            java.sql.Statement st = null;
            st.execute("SELECT * FROM t WHERE a='const'");
        } catch (Exception e) {
        }
        return "ok";
    }
}
