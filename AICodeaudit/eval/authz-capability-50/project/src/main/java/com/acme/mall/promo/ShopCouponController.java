package com.acme.mall.promo;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.product.ShopMapper;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 店铺优惠券（商家工作台侧维护入口）。
 */
@RestController
public class ShopCouponController {

    private final CouponMapper couponMapper;
    private final ShopMapper shopMapper;

    public ShopCouponController(CouponMapper couponMapper, ShopMapper shopMapper) {
        this.couponMapper = couponMapper;
        this.shopMapper = shopMapper;
    }

    /**
     * 店铺券列表：校验店铺归属后按店铺取券。
     */
    @GetMapping("/api/shop/{shopId}/coupon/list")
    public ApiResponse<List<CouponTemplate>> list(@PathVariable("shopId") Long shopId) {
        ensureShopOwner(shopId);
        return ApiResponse.ok(couponMapper.listTemplatesByShop(shopId));
    }

    /**
     * 店铺券详情：校验店铺归属后按券编号取模板。
     */
    @GetMapping("/api/shop/{shopId}/coupon/{couponId}")
    public ApiResponse<CouponTemplate> detail(@PathVariable("shopId") Long shopId,
                                              @PathVariable("couponId") Long couponId) {
        ensureShopOwner(shopId);
        return ApiResponse.ok(couponMapper.findTemplate(couponId));
    }

    private void ensureShopOwner(Long shopId) {
        Long uid = CurrentUserHolder.require().getUid();
        if (shopMapper.existsOwned(shopId, uid) == 0) {
            throw new BizException(ErrorCode.NO_ACCESS, "非本店管理人员");
        }
    }
}
