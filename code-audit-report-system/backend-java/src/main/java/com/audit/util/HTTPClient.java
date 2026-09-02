package com.audit.util;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * HTTP客户端工具类，用于发送HTTP请求
 */
public class HTTPClient {

    private static final Logger logger = LoggerFactory.getLogger(HTTPClient.class);
    private static final int DEFAULT_CONNECT_TIMEOUT = 5000; // 默认连接超时时间：5秒
    private static final int DEFAULT_READ_TIMEOUT = 10000; // 默认读取超时时间：10秒

    /**
     * 发送POST请求
     *
     * @param url   请求URL
     * @param body  请求体
     * @return 响应字符串
     * @throws IOException 如果请求过程中发生IO异常
     */
    /**
     * Send application/x-www-form-urlencoded POST request.
     */
    public String postForm(String url, String formBody) throws IOException {
        logger.info("发送表单POST请求到URL: {}", url);

        URL requestUrl = new URL(url);
        HttpURLConnection connection = (HttpURLConnection) requestUrl.openConnection();

        try {
            connection.setRequestMethod("POST");
            connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
            connection.setRequestProperty("Accept", "application/json");
            connection.setConnectTimeout(DEFAULT_CONNECT_TIMEOUT);
            connection.setReadTimeout(DEFAULT_READ_TIMEOUT);
            connection.setDoOutput(true);

            if (formBody != null && !formBody.isEmpty()) {
                try (OutputStream outputStream = connection.getOutputStream()) {
                    byte[] input = formBody.getBytes(StandardCharsets.UTF_8);
                    outputStream.write(input, 0, input.length);
                }
            }

            int responseCode = connection.getResponseCode();
            logger.info("表单POST请求响应状态码: {}", responseCode);

            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(
                            responseCode >= 200 && responseCode < 300
                                    ? connection.getInputStream()
                                    : connection.getErrorStream(),
                            StandardCharsets.UTF_8))) {
                StringBuilder response = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    response.append(line);
                }
                return response.toString();
            }
        } finally {
            connection.disconnect();
        }
    }

    public String post(String url, String body) throws IOException {
        logger.info("发送POST请求到URL: {}", url);
        logger.debug("请求体: {}", body);

        // 创建URL对象
        URL requestUrl = new URL(url);
        // 打开连接
        HttpURLConnection connection = (HttpURLConnection) requestUrl.openConnection();

        try {
            // 设置请求方法为POST
            connection.setRequestMethod("POST");
            // 设置请求属性
            connection.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            connection.setRequestProperty("Accept", "application/json");
            // 设置连接和读取超时
            connection.setConnectTimeout(DEFAULT_CONNECT_TIMEOUT);
            connection.setReadTimeout(DEFAULT_READ_TIMEOUT);
            // 允许输出（发送请求体）
            connection.setDoOutput(true);

            // 发送请求体
            if (body != null && !body.isEmpty()) {
                try (OutputStream outputStream = connection.getOutputStream()) {
                    byte[] input = body.getBytes(StandardCharsets.UTF_8);
                    outputStream.write(input, 0, input.length);
                }
            }

            // 获取响应状态码
            int responseCode = connection.getResponseCode();
            logger.info("POST请求响应状态码: {}", responseCode);

            // 获取响应内容
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(
                            responseCode >= 200 && responseCode < 300 
                                    ? connection.getInputStream() 
                                    : connection.getErrorStream(), 
                            StandardCharsets.UTF_8))) {
                StringBuilder response = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    response.append(line);
                }
                String responseBody = response.toString();
                logger.debug("响应体: {}", responseBody);
                return responseBody;
            }
        } finally {
            // 关闭连接
            connection.disconnect();
        }
    }

    /**
     * 发送POST请求（带自定义超时设置）
     *
     * @param url            请求URL
     * @param body           请求体
     * @param connectTimeout 连接超时时间（毫秒）
     * @param readTimeout    读取超时时间（毫秒）
     * @return 响应字符串
     * @throws IOException 如果请求过程中发生IO异常
     */
    public String post(String url, String body, int connectTimeout, int readTimeout) throws IOException {
        logger.info("发送POST请求到URL: {}, 连接超时: {}ms, 读取超时: {}ms", 
                url, connectTimeout, readTimeout);
        logger.debug("请求体: {}", body);

        // 创建URL对象
        URL requestUrl = new URL(url);
        // 打开连接
        HttpURLConnection connection = (HttpURLConnection) requestUrl.openConnection();

        try {
            // 设置请求方法为POST
            connection.setRequestMethod("POST");
            // 设置请求属性
            connection.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            connection.setRequestProperty("Accept", "application/json");
            // 设置连接和读取超时
            connection.setConnectTimeout(connectTimeout);
            connection.setReadTimeout(readTimeout);
            // 允许输出（发送请求体）
            connection.setDoOutput(true);

            // 发送请求体
            if (body != null && !body.isEmpty()) {
                try (OutputStream outputStream = connection.getOutputStream()) {
                    byte[] input = body.getBytes(StandardCharsets.UTF_8);
                    outputStream.write(input, 0, input.length);
                }
            }

            // 获取响应状态码
            int responseCode = connection.getResponseCode();
            logger.info("POST请求响应状态码: {}", responseCode);

            // 获取响应内容
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(
                            responseCode >= 200 && responseCode < 300 
                                    ? connection.getInputStream() 
                                    : connection.getErrorStream(), 
                            StandardCharsets.UTF_8))) {
                StringBuilder response = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    response.append(line);
                }
                String responseBody = response.toString();
                logger.debug("响应体: {}", responseBody);
                return responseBody;
            }
        } finally {
            // 关闭连接
            connection.disconnect();
        }
    }
}
