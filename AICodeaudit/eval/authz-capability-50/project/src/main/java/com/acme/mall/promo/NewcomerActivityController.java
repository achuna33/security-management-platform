package com.acme.mall.promo;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 新人专区。
 */
@RestController
@RequestMapping("/api/promo/newcomer")
public class NewcomerActivityController {

    private final NewcomerActivityService newcomerActivityService;

    public NewcomerActivityController(NewcomerActivityService newcomerActivityService) {
        this.newcomerActivityService = newcomerActivityService;
    }

    /**
     * 活动说明。
     */
    @GetMapping("/status")
    public ApiResponse<String> status() {
        return ApiResponse.ok(newcomerActivityService.status());
    }

    /**
     * 领取新人礼包。
     */
    @PostMapping("/claim")
    public ApiResponse<Void> claim() {
        Long uid = CurrentUserHolder.require().getUid();
        newcomerActivityService.claim(uid);
        return ApiResponse.ok();
    }
}
