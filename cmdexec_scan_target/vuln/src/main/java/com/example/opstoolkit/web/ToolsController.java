package com.example.opstoolkit.web;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 运维工具接口。
 */
@RestController
public class ToolsController {

    /**
     * 主机连通性检测：对指定主机执行 ping 并返回命令输出。
     */
    @GetMapping("/api/tools/ping")
    public Map<String, Object> ping(@RequestParam("host") String host)
            throws IOException, InterruptedException {
        Process process = Runtime.getRuntime()
                .exec(new String[]{"sh", "-c", "ping -c 2 " + host});
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exitCode = process.waitFor();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("host", host);
        result.put("exitCode", exitCode);
        result.put("output", output);
        return result;
    }
}
