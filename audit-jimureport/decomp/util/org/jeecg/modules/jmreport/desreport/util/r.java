/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  org.apache.hc.client5.http.classic.HttpClient
 *  org.apache.hc.client5.http.impl.classic.CloseableHttpClient
 *  org.apache.hc.client5.http.impl.classic.HttpClients
 *  org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder
 *  org.apache.hc.client5.http.io.HttpClientConnectionManager
 *  org.apache.hc.client5.http.socket.LayeredConnectionSocketFactory
 *  org.apache.hc.client5.http.ssl.SSLConnectionSocketFactory
 *  org.apache.hc.core5.ssl.SSLContexts
 *  org.apache.hc.core5.ssl.TrustStrategy
 *  org.springframework.http.HttpEntity
 *  org.springframework.http.HttpHeaders
 *  org.springframework.http.HttpMethod
 *  org.springframework.http.ResponseEntity
 *  org.springframework.http.client.ClientHttpRequestFactory
 *  org.springframework.http.client.HttpComponentsClientHttpRequestFactory
 *  org.springframework.http.converter.FormHttpMessageConverter
 *  org.springframework.http.converter.StringHttpMessageConverter
 *  org.springframework.util.MultiValueMap
 *  org.springframework.web.client.RestTemplate
 */
package org.jeecg.modules.jmreport.desreport.util;

import java.nio.charset.StandardCharsets;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Map;
import javax.net.ssl.SSLContext;
import org.apache.hc.client5.http.classic.HttpClient;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.io.HttpClientConnectionManager;
import org.apache.hc.client5.http.socket.LayeredConnectionSocketFactory;
import org.apache.hc.client5.http.ssl.SSLConnectionSocketFactory;
import org.apache.hc.core5.ssl.SSLContexts;
import org.apache.hc.core5.ssl.TrustStrategy;
import org.jeecg.modules.jmreport.common.util.JimuSpringContextUtils;
import org.jeecg.modules.jmreport.common.util.OkConvertUtils;
import org.jeecg.modules.jmreport.config.JmReportBaseConfig;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.http.converter.StringHttpMessageConverter;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestTemplate;

public class r {
    private static final RestTemplate a;

    public static CloseableHttpClient getHttpsClient() {
        SSLContext sslContext = null;
        try {
            sslContext = SSLContexts.custom().loadTrustMaterial((KeyStore)null, new TrustStrategy(){

                public boolean isTrusted(X509Certificate[] x509Certificates, String s) throws CertificateException {
                    return true;
                }
            }).build();
        }
        catch (KeyManagementException | KeyStoreException | NoSuchAlgorithmException e) {
            e.getStackTrace();
        }
        SSLConnectionSocketFactory sslConnectionSocketFactory = new SSLConnectionSocketFactory(sslContext);
        CloseableHttpClient httpClient = HttpClients.custom().setConnectionManager((HttpClientConnectionManager)PoolingHttpClientConnectionManagerBuilder.create().setSSLSocketFactory((LayeredConnectionSocketFactory)sslConnectionSocketFactory).build()).build();
        return httpClient;
    }

    public static <T> ResponseEntity<T> a(String url, Class<T> responseType) {
        return a.getForEntity(url, responseType, new Object[0]);
    }

    public static <T> ResponseEntity<T> a(String url, Class<T> responseType, Object ... uriVariables) {
        return a.getForEntity(url, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, Class<T> responseType, Map<String, ?> uriVariables) {
        return a.getForEntity(url, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, Map<String, String> headers, Class<T> responseType, Object ... uriVariables) {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setAll(headers);
        return r.a(url, httpHeaders, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, HttpHeaders headers, Class<T> responseType, Object ... uriVariables) {
        HttpEntity requestEntity = new HttpEntity((MultiValueMap)headers);
        return r.a(url, HttpMethod.GET, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, Map<String, String> headers, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setAll(headers);
        return r.a(url, httpHeaders, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, HttpHeaders headers, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpEntity requestEntity = new HttpEntity((MultiValueMap)headers);
        return r.a(url, HttpMethod.GET, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, Class<T> responseType) {
        return a.postForEntity(url, (Object)HttpEntity.EMPTY, responseType, new Object[0]);
    }

    public static <T> ResponseEntity<T> a(String url, Object requestBody, Class<T> responseType) {
        return a.postForEntity(url, requestBody, responseType, new Object[0]);
    }

    public static <T> ResponseEntity<T> a(String url, Object requestBody, Class<T> responseType, Object ... uriVariables) {
        return a.postForEntity(url, requestBody, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, Object requestBody, Class<T> responseType, Map<String, ?> uriVariables) {
        return a.postForEntity(url, requestBody, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, Map<String, String> headers, Object requestBody, Class<T> responseType, Object ... uriVariables) {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setAll(headers);
        return r.a(url, httpHeaders, requestBody, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, HttpHeaders headers, Object requestBody, Class<T> responseType, Object ... uriVariables) {
        HttpEntity requestEntity = new HttpEntity(requestBody, (MultiValueMap)headers);
        return r.a(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, Map<String, String> headers, Object requestBody, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setAll(headers);
        return r.a(url, httpHeaders, requestBody, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, HttpHeaders headers, Object requestBody, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpEntity requestEntity = new HttpEntity(requestBody, (MultiValueMap)headers);
        return r.a(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, HttpEntity<?> requestEntity, Class<T> responseType, Object ... uriVariables) {
        return a.exchange(url, HttpMethod.POST, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, HttpEntity<?> requestEntity, Class<T> responseType, Map<String, ?> uriVariables) {
        return a.exchange(url, HttpMethod.POST, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, Class<T> responseType, Object ... uriVariables) {
        return r.b(url, HttpEntity.EMPTY, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, Object requestBody, Class<T> responseType, Object ... uriVariables) {
        HttpEntity requestEntity = new HttpEntity(requestBody);
        return r.b(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, Object requestBody, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpEntity requestEntity = new HttpEntity(requestBody);
        return r.b(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, Map<String, String> headers, Object requestBody, Class<T> responseType, Object ... uriVariables) {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setAll(headers);
        return r.b(url, httpHeaders, requestBody, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, HttpHeaders headers, Object requestBody, Class<T> responseType, Object ... uriVariables) {
        HttpEntity requestEntity = new HttpEntity(requestBody, (MultiValueMap)headers);
        return r.b(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, Map<String, String> headers, Object requestBody, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setAll(headers);
        return r.b(url, httpHeaders, requestBody, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, HttpHeaders headers, Object requestBody, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpEntity requestEntity = new HttpEntity(requestBody, (MultiValueMap)headers);
        return r.b(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, HttpEntity<?> requestEntity, Class<T> responseType, Object ... uriVariables) {
        return a.exchange(url, HttpMethod.PUT, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, HttpEntity<?> requestEntity, Class<T> responseType, Map<String, ?> uriVariables) {
        return a.exchange(url, HttpMethod.PUT, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> c(String url, Class<T> responseType, Object ... uriVariables) {
        return r.c(url, HttpEntity.EMPTY, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, Class<T> responseType, Map<String, ?> uriVariables) {
        return r.c(url, HttpEntity.EMPTY, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> c(String url, Object requestBody, Class<T> responseType, Object ... uriVariables) {
        HttpEntity requestEntity = new HttpEntity(requestBody);
        return r.c(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> c(String url, Object requestBody, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpEntity requestEntity = new HttpEntity(requestBody);
        return r.c(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, Map<String, String> headers, Class<T> responseType, Object ... uriVariables) {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setAll(headers);
        return r.b(url, httpHeaders, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, HttpHeaders headers, Class<T> responseType, Object ... uriVariables) {
        HttpEntity requestEntity = new HttpEntity((MultiValueMap)headers);
        return r.c(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, Map<String, String> headers, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setAll(headers);
        return r.b(url, httpHeaders, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> b(String url, HttpHeaders headers, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpEntity requestEntity = new HttpEntity((MultiValueMap)headers);
        return r.c(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> c(String url, Map<String, String> headers, Object requestBody, Class<T> responseType, Object ... uriVariables) {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setAll(headers);
        return r.c(url, httpHeaders, requestBody, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> c(String url, HttpHeaders headers, Object requestBody, Class<T> responseType, Object ... uriVariables) {
        HttpEntity requestEntity = new HttpEntity(requestBody, (MultiValueMap)headers);
        return r.c(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> c(String url, Map<String, String> headers, Object requestBody, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setAll(headers);
        return r.c(url, httpHeaders, requestBody, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> c(String url, HttpHeaders headers, Object requestBody, Class<T> responseType, Map<String, ?> uriVariables) {
        HttpEntity requestEntity = new HttpEntity(requestBody, (MultiValueMap)headers);
        return r.c(url, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> c(String url, HttpEntity<?> requestEntity, Class<T> responseType, Object ... uriVariables) {
        return a.exchange(url, HttpMethod.DELETE, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> c(String url, HttpEntity<?> requestEntity, Class<T> responseType, Map<String, ?> uriVariables) {
        return a.exchange(url, HttpMethod.DELETE, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, HttpMethod method, HttpEntity<?> requestEntity, Class<T> responseType, Object ... uriVariables) {
        return a.exchange(url, method, requestEntity, responseType, uriVariables);
    }

    public static <T> ResponseEntity<T> a(String url, HttpMethod method, HttpEntity<?> requestEntity, Class<T> responseType, Map<String, ?> uriVariables) {
        return a.exchange(url, method, requestEntity, responseType, uriVariables);
    }

    public static RestTemplate getRestTemplate() {
        return a;
    }

    static {
        JmReportBaseConfig jmBaseConfig = JimuSpringContextUtils.getBean(JmReportBaseConfig.class);
        Integer connectTimeout = jmBaseConfig.getConnectTimeout();
        if (OkConvertUtils.isEmpty(connectTimeout)) {
            connectTimeout = 5000;
        }
        HttpComponentsClientHttpRequestFactory requestFactory = new HttpComponentsClientHttpRequestFactory();
        CloseableHttpClient httpClient = r.getHttpsClient();
        requestFactory.setHttpClient((HttpClient)httpClient);
        requestFactory.setConnectTimeout(connectTimeout.intValue());
        a = new RestTemplate((ClientHttpRequestFactory)requestFactory);
        FormHttpMessageConverter fastConverter = new FormHttpMessageConverter();
        a.getMessageConverters().add(fastConverter);
        a.getMessageConverters().set(1, new StringHttpMessageConverter(StandardCharsets.UTF_8));
    }
}
