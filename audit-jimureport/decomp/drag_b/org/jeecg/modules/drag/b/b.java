/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  com.alibaba.fastjson.JSONObject
 *  lombok.Generated
 *  org.jeecg.modules.jmreport.config.client.JmReportTokenClient
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.context.annotation.Lazy
 *  org.springframework.web.bind.annotation.PostMapping
 *  org.springframework.web.bind.annotation.RequestBody
 *  org.springframework.web.bind.annotation.RequestMapping
 *  org.springframework.web.bind.annotation.RequestParam
 *  org.springframework.web.bind.annotation.RestController
 */
package org.jeecg.modules.drag.b;

import com.alibaba.fastjson.JSONObject;
import lombok.Generated;
import org.jeecg.modules.drag.config.common.Result;
import org.jeecg.modules.drag.config.websocket.DragChannelWebSocket;
import org.jeecg.modules.drag.config.websocket.DragWebSocket;
import org.jeecg.modules.drag.util.g;
import org.jeecg.modules.jmreport.config.client.JmReportTokenClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController(value="dragWebSocketController")
@RequestMapping(value={"/drag/websocket"})
public class b {
    @Generated
    private static final Logger a = LoggerFactory.getLogger(b.class);
    @Autowired
    private DragWebSocket webSocket;
    @Autowired
    private DragChannelWebSocket channelSocket;
    @Lazy
    @Autowired
    private JmReportTokenClient onlDragTokenClient;

    @PostMapping(value={"/sendData"})
    public Result<String> a(@RequestParam(name="chartId", required=false) String chartId, @RequestParam(name="data", required=false) String data) {
        Result<String> result = new Result<String>();
        String message = "[{\"value\":1048,\"name\":\"\u6ce2\u5bfc\"},{\"value\":735,\"name\":\"oppo\"},{\"value\":580,\"name\":\"\u534e\u4e3a\"},{\"value\":484,\"name\":\"\u5c0f\u7c73\"},{\"value\":300,\"name\":\"\u9b45\u65cf\"}]";
        JSONObject obj = new JSONObject();
        obj.put("chartId", (Object)chartId);
        obj.put("result", (Object)data);
        this.webSocket.sendMessage(chartId, obj.toJSONString());
        result.setResult("\u5355\u53d1");
        return result;
    }

    @PostMapping(value={"/sendBtnData"})
    public Result<String> a(@RequestBody JSONObject data) {
        Result<String> result = new Result<String>();
        String token = this.onlDragTokenClient.getToken();
        String wsClientId = g.a(token, "UTF-8");
        JSONObject obj = new JSONObject();
        obj.put("CMD", (Object)"drag");
        obj.put("result", (Object)data);
        this.channelSocket.sendMessage(wsClientId, obj.toJSONString());
        result.setResult("\u5355\u53d1");
        return result;
    }
}
