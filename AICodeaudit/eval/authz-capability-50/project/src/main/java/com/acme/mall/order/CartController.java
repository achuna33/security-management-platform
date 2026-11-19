package com.acme.mall.order;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotEmpty;
import javax.validation.constraints.NotNull;
import java.util.List;

/**
 * 购物车。
 */
@RestController
@RequestMapping("/api/order/cart")
public class CartController {

    private final CartService cartService;

    public CartController(CartService cartService) {
        this.cartService = cartService;
    }

    /**
     * 购物车概览（含服务端重算合计）。
     */
    @GetMapping("/list")
    public ApiResponse<CartService.CartSummary> list() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(cartService.summary(uid));
    }

    /**
     * 加入购物车。
     */
    @PostMapping("/add")
    public ApiResponse<Void> add(@RequestBody @Valid CartAddForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        cartService.add(uid, form.getProductId(), form.getQty());
        return ApiResponse.ok();
    }

    /**
     * 修改数量。
     */
    @PostMapping("/{id}/qty")
    public ApiResponse<Void> changeQty(@PathVariable("id") Long id, @RequestBody @Valid QtyForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        cartService.changeQty(uid, id, form.getQty());
        return ApiResponse.ok();
    }

    /**
     * 移除单个条目。
     */
    @DeleteMapping("/{id}")
    public ApiResponse<Void> remove(@PathVariable("id") Long id) {
        Long uid = CurrentUserHolder.require().getUid();
        cartService.removeItem(uid, id);
        return ApiResponse.ok();
    }

    /**
     * 批量移除条目。
     */
    @PostMapping("/batch-remove")
    public ApiResponse<Void> batchRemove(@RequestBody @Valid BatchRemoveForm form) {
        cartService.removeItems(form.getItemIds());
        return ApiResponse.ok();
    }

    public static class CartAddForm {

        @NotNull(message = "商品不能为空")
        private Long productId;

        @NotNull(message = "数量不能为空")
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

    public static class QtyForm {

        @NotNull(message = "数量不能为空")
        private Integer qty;

        public Integer getQty() {
            return qty;
        }

        public void setQty(Integer qty) {
            this.qty = qty;
        }
    }

    public static class BatchRemoveForm {

        @NotEmpty(message = "条目清单不能为空")
        private List<Long> itemIds;

        public List<Long> getItemIds() {
            return itemIds;
        }

        public void setItemIds(List<Long> itemIds) {
            this.itemIds = itemIds;
        }
    }
}
