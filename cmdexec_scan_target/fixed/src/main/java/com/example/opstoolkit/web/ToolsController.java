package com.example.opstoolkit.web;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 运维工具接口。
 */
@RestController
public class ToolsController {

    /**
     * 主机名白名单：仅允许字母、数字、点、冒号（IPv6）与连字符，长度不超过 253，
     * 且不允许以连字符开头——从字符层面排除空格、分号、管道等 shell 元字符，
     * 同时避免 host 被 ping 自身解析为命令行选项。
     */
    private static final Pattern ALLOWED_HOST = Pattern.compile("^(?!-)[A-Za-z0-9.:-]{1,253}$");

    /**
     * 主机连通性检测：对指定主机执行 ping 并返回命令输出。
     *
     * 修复方式：
     * 1. 输入白名单校验，非法主机名直接拒绝；
     * 2. 使用 ProcessBuilder 以参数数组方式传参，不经过 shell 解释，
     *    用户输入只会成为 ping 的单个参数，无法注入额外命令。
     */
    @GetMapping("/api/tools/ping")
    public Map<String, Object> ping(@RequestParam("host") String host)
            throws IOException, InterruptedException {
        Map<String, Object> result = new LinkedHashMap<>();
        if (host == null || !ALLOWED_HOST.matcher(host).matches()) {
            result.put("error", "invalid host");
            return result;
        }

        Process process = new ProcessBuilder("ping", "-c", "2", host)
                .redirectErrorStream(true)
                .start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exitCode = process.waitFor();

        result.put("host", host);
        result.put("exitCode", exitCode);
        result.put("output", output);
        return result;
    }
}
