// TODO-202 Java 靶点：WebSocket 消息源形态（@ServerEndpoint onMessage 参数 → sink）
package org.owasp.benchmark.testcode;
import java.io.IOException;
import javax.websocket.OnMessage;
import javax.websocket.server.ServerEndpoint;

@ServerEndpoint("/ws/test")
public class WsHopVuln1 {
    @OnMessage
    public String onMessage(String message) throws IOException {
        try {
            java.sql.Statement st = null;
            st.execute("SELECT * FROM t WHERE a='" + message + "'");
        } catch (Exception e) {
        }
        return "ok";
    }
}
