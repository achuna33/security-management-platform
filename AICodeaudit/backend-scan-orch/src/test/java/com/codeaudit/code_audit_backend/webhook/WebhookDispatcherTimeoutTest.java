package com.codeaudit.code_audit_backend.webhook;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.http.client.SimpleClientHttpRequestFactory;

import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * P2 告警接线补强：Dispatcher 必须带 connect/read 超时，
 * 否则一次故障端点即可挂死 @Async 线程池（方案 §2 In「顺手修的坑」）。
 */
class WebhookDispatcherTimeoutTest {

    @Test
    void restTemplateShouldApplyConfiguredTimeouts() throws Exception {
        WebhookEndpointRepository endpointRepository = mock(WebhookEndpointRepository.class);
        WebhookDeliveryRepository deliveryRepository = mock(WebhookDeliveryRepository.class);

        WebhookDispatcher dispatcher = new WebhookDispatcher(
                endpointRepository, deliveryRepository, new ObjectMapper(), 2500, 4500);

        Field restTemplateField = WebhookDispatcher.class.getDeclaredField("restTemplate");
        restTemplateField.setAccessible(true);
        Object restTemplate = restTemplateField.get(dispatcher);
        Object factory = restTemplate.getClass().getMethod("getRequestFactory").invoke(restTemplate);
        assertTrue(factory instanceof SimpleClientHttpRequestFactory,
                "unexpected request factory type: " + factory.getClass());
        // 该 Spring 版本的 SimpleClientHttpRequestFactory 只有 setter，反射读字段断言
        assertEquals(2500, readIntField(factory, "connectTimeout"));
        assertEquals(4500, readIntField(factory, "readTimeout"));
    }

    private static int readIntField(Object target, String name) throws Exception {
        for (Class<?> type = target.getClass(); type != null; type = type.getSuperclass()) {
            try {
                Field field = type.getDeclaredField(name);
                field.setAccessible(true);
                return field.getInt(target);
            } catch (NoSuchFieldException ignored) {
                // 沿超类链继续找
            }
        }
        throw new NoSuchFieldException(name);
    }
}
