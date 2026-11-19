package com.acme.mall.promo;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 秒杀活动。
 */
@RestController
@RequestMapping("/api/promo/seckill")
public class SeckillController {

    private final SeckillService seckillService;

    public SeckillController(SeckillService seckillService) {
        this.seckillService = seckillService;
    }

    /**
     * 进行中的活动。
     */
    @GetMapping("/ongoing")
    public ApiResponse<List<SeckillActivity>> ongoing() {
        return ApiResponse.ok(seckillService.ongoing());
    }

    /**
     * 活动详情。
     */
    @GetMapping("/{id}")
    public ApiResponse<SeckillActivity> detail(@PathVariable("id") Long id) {
        return ApiResponse.ok(seckillService.detail(id));
    }

    /**
     * 秒杀下单。
     */
    @PostMapping("/{id}/claim")
    public ApiResponse<String> claim(@PathVariable("id") Long id) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(seckillService.claim(uid, id));
    }

    /**
     * 我的秒杀记录。
     */
    @GetMapping("/mine")
    public ApiResponse<List<SeckillClaim>> mine() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(seckillService.myClaims(uid));
    }
}
