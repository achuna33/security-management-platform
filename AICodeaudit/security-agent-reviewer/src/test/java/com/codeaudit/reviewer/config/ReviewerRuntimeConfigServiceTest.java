package com.codeaudit.reviewer.config;

import com.codeaudit.reviewer.model.ReviewerConfigRequest;
import com.codeaudit.reviewer.model.ReviewerConfigStatus;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ReviewerRuntimeConfigServiceTest {

    @Test
    void applyPreservesExistingApiKeyWhenRequestLeavesItBlank() {
        ReviewerProperties properties = new ReviewerProperties();
        properties.setApiKey("existing-key");
        ReviewerRuntimeConfigService service = new ReviewerRuntimeConfigService(properties);
        ReviewerConfigRequest request = new ReviewerConfigRequest();
        request.setModelEnabled(true);
        request.setModelName("qwen-plus");
        request.setApiKey("");

        ReviewerConfigStatus status = service.apply(request);

        assertThat(status.isApiKeyConfigured()).isTrue();
        assertThat(status.getState()).isEqualTo("READY");
        assertThat(service.snapshot().getApiKey()).isEqualTo("existing-key");
    }

    @Test
    void enabledModelRequiresApiKey() {
        ReviewerRuntimeConfigService service =
                new ReviewerRuntimeConfigService(new ReviewerProperties());
        ReviewerConfigRequest request = new ReviewerConfigRequest();
        request.setModelEnabled(true);

        assertThatThrownBy(() -> service.apply(request))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("API Key");
    }

    @Test
    void canExplicitlyClearApiKeyWhenModelIsDisabled() {
        ReviewerProperties properties = new ReviewerProperties();
        properties.setApiKey("existing-key");
        ReviewerRuntimeConfigService service = new ReviewerRuntimeConfigService(properties);
        ReviewerConfigRequest request = new ReviewerConfigRequest();
        request.setClearApiKey(true);
        request.setModelEnabled(false);

        ReviewerConfigStatus status = service.apply(request);

        assertThat(status.isApiKeyConfigured()).isFalse();
        assertThat(service.snapshot().getApiKey()).isEmpty();
    }
}
