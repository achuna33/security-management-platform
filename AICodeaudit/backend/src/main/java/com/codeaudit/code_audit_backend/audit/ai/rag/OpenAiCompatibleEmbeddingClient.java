package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * OpenAI 兼容 {@code POST /embeddings}。失败返回 null，由调用方回退哈希向量。
 */
public final class OpenAiCompatibleEmbeddingClient {

    private static final int CONNECT_MS = 8000;
    private static final int READ_MS = 25000;

    private OpenAiCompatibleEmbeddingClient() {
    }

    public static List<float[]> embed(String endpoint, String apiKey, String model, List<String> inputs) {
        if (inputs == null || inputs.isEmpty() || endpoint == null || endpoint.trim().isEmpty()) {
            return null;
        }
        try {
            JSONObject body = new JSONObject();
            body.put("model", model == null || model.trim().isEmpty() ? "text-embedding-3-small" : model.trim());
            JSONArray input = new JSONArray();
            for (int i = 0; i < inputs.size(); i++) {
                input.add(inputs.get(i) == null ? "" : inputs.get(i));
            }
            body.put("input", input);
            String raw = postJson(embeddingsUrl(endpoint), apiKey, body.toJSONString());
            return parseEmbeddings(raw, inputs.size());
        } catch (Exception e) {
            return null;
        }
    }

    static String embeddingsUrl(String endpoint) {
        String base = endpoint.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        if (base.endsWith("/embeddings")) {
            return base;
        }
        if (base.endsWith("/chat/completions")) {
            base = base.substring(0, base.length() - "/chat/completions".length());
        }
        return base + "/embeddings";
    }

    static List<float[]> parseEmbeddings(String raw, int expected) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        JSONObject json = JSON.parseObject(raw);
        if (json == null) {
            return null;
        }
        JSONArray data = json.getJSONArray("data");
        if (data == null || data.isEmpty()) {
            return null;
        }
        float[][] ordered = new float[expected][];
        for (int i = 0; i < data.size(); i++) {
            JSONObject row = data.getJSONObject(i);
            if (row == null) {
                continue;
            }
            int index = row.getIntValue("index", i);
            JSONArray values = row.getJSONArray("embedding");
            if (values == null || index < 0 || index >= expected) {
                continue;
            }
            float[] vec = new float[values.size()];
            for (int j = 0; j < values.size(); j++) {
                vec[j] = values.getFloatValue(j);
            }
            ordered[index] = vec;
        }
        List<float[]> result = new ArrayList<float[]>();
        for (int i = 0; i < expected; i++) {
            if (ordered[i] == null) {
                return null;
            }
            result.add(ordered[i]);
        }
        return result;
    }

    private static String postJson(String url, String apiKey, String body) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setRequestMethod("POST");
        conn.setConnectTimeout(CONNECT_MS);
        conn.setReadTimeout(READ_MS);
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/json");
        if (apiKey != null && !apiKey.trim().isEmpty()) {
            conn.setRequestProperty("Authorization", "Bearer " + apiKey.trim());
        }
        OutputStream os = conn.getOutputStream();
        try {
            os.write(body.getBytes(StandardCharsets.UTF_8));
        } finally {
            os.close();
        }
        int code = conn.getResponseCode();
        InputStream stream = code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream();
        if (stream == null) {
            return null;
        }
        BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8));
        try {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line);
            }
            if (code < 200 || code >= 300) {
                return null;
            }
            return sb.toString();
        } finally {
            reader.close();
        }
    }
}
