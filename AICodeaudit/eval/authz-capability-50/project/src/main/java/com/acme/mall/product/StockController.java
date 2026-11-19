package com.acme.mall.product;

import com.acme.mall.auth.RoleGate;
import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUser;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.RoleLabel;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotNull;

/**
 * 商品库存。
 */
@RestController
@RequestMapping("/api/product/stock")
public class StockController {

    private final StockService stockService;

    public StockController(StockService stockService) {
        this.stockService = stockService;
    }

    /**
     * 查看库存。
     */
    @GetMapping("/view")
    public ApiResponse<ProductStock> view(@RequestParam("productId") Long productId) {
        CurrentUser user = CurrentUserHolder.require();
        boolean opsStaff = user.atLeast(RoleLabel.OPS);
        return ApiResponse.ok(stockService.view(user.getShopId(), opsStaff, productId));
    }

    /**
     * 商家补货：乐观锁条件更新。
     */
    @PostMapping("/restock")
    public ApiResponse<Void> restock(@RequestBody @Valid RestockForm form) {
        CurrentUser user = CurrentUserHolder.require();
        stockService.replenish(user.getShopId(), form.getProductId(), form.getDelta());
        return ApiResponse.ok();
    }

    /**
     * 运营库存校正。
     */
    @PostMapping("/adjust")
    @RoleGate({"OPS", "ADMIN"})
    public ApiResponse<Void> adjust(@RequestBody @Valid AdjustForm form) {
        stockService.correct(form.getProductId(), form.getQty());
        return ApiResponse.ok();
    }

    /**
     * 大促备货冻结。
     */
    @PostMapping("/freeze")
    @RoleGate({"OPS", "MERCHANT"})
    public ApiResponse<Void> freeze(@RequestBody @Valid FreezeForm form) {
        stockService.freeze(form.getProductId(), form.getQty());
        return ApiResponse.ok();
    }

    public static class RestockForm {

        @NotNull(message = "商品不能为空")
        private Long productId;

        @NotNull(message = "补货数量不能为空")
        private Integer delta;

        public Long getProductId() {
            return productId;
        }

        public void setProductId(Long productId) {
            this.productId = productId;
        }

        public Integer getDelta() {
            return delta;
        }

        public void setDelta(Integer delta) {
            this.delta = delta;
        }
    }

    public static class AdjustForm {

        @NotNull(message = "商品不能为空")
        private Long productId;

        @NotNull(message = "库存数量不能为空")
        private Integer qty;

        public Long getProductId() {
            return productId;
        }

        public void setProductId(Long productId) {
            this.productId = productId;
        }

        public Integer getQty() {
            return qty;
        }

        public void setQty(Integer qty) {
            this.qty = qty;
        }
    }

    public static class FreezeForm {

        @NotNull(message = "商品不能为空")
        private Long productId;

        @NotNull(message = "冻结数量不能为空")
        private Integer qty;

        public Long getProductId() {
            return productId;
        }

        public void setProductId(Long productId) {
            this.productId = productId;
        }

        public Integer getQty() {
            return qty;
        }

        public void setQty(Integer qty) {
            this.qty = qty;
        }
    }
}
