package com.acme.mall.product;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUser;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.common.RoleLabel;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 商家数据报表：运营人员与本店商家查看店铺经营摘要。
 */
@RestController
@RequestMapping("/api/merchant/shop-report")
public class ShopReportController {

    private final ShopMapper shopMapper;
    private final ProductMapper productMapper;
    private final ModerationMapper moderationMapper;

    public ShopReportController(ShopMapper shopMapper, ProductMapper productMapper, ModerationMapper moderationMapper) {
        this.shopMapper = shopMapper;
        this.productMapper = productMapper;
        this.moderationMapper = moderationMapper;
    }

    /**
     * 店铺经营摘要：运营或本店商家可见。
     */
    @GetMapping("/digest")
    public ApiResponse<ShopDigest> digest(@RequestParam("shopId") Long shopId) {
        CurrentUser user = CurrentUserHolder.require();
        if (user.hasRole(RoleLabel.OPS) || user.hasRole(RoleLabel.MERCHANT)
                || shopMapper.existsOwned(shopId, user.getUid()) > 0) {
            ShopDigest digest = new ShopDigest();
            digest.setShopId(shopId);
            digest.setOnSaleCount(productMapper.countOnSaleByShop(shopId));
            digest.setTotalCount(productMapper.countByShop(shopId));
            digest.setPendingModerationCount(moderationMapper.countPendingByShop(shopId));
            return ApiResponse.ok(digest);
        }
        throw new BizException(ErrorCode.NO_ACCESS, "仅运营或本店商家可查看");
    }

    /**
     * 店铺趋势占位：与摘要同一权限口径。
     */
    @GetMapping("/trend")
    public ApiResponse<ShopDigest> trend(@RequestParam("shopId") Long shopId) {
        return digest(shopId);
    }

    public static class ShopDigest {

        private Long shopId;
        private int onSaleCount;
        private int totalCount;
        private int pendingModerationCount;

        public Long getShopId() {
            return shopId;
        }

        public void setShopId(Long shopId) {
            this.shopId = shopId;
        }

        public int getOnSaleCount() {
            return onSaleCount;
        }

        public void setOnSaleCount(int onSaleCount) {
            this.onSaleCount = onSaleCount;
        }

        public int getTotalCount() {
            return totalCount;
        }

        public void setTotalCount(int totalCount) {
            this.totalCount = totalCount;
        }

        public int getPendingModerationCount() {
            return pendingModerationCount;
        }

        public void setPendingModerationCount(int pendingModerationCount) {
            this.pendingModerationCount = pendingModerationCount;
        }
    }
}
