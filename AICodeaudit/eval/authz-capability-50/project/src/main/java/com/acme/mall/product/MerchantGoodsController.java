package com.acme.mall.product;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUser;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;
import java.util.List;

/**
 * 商家工作台：商品管理（商家层级入口统一在工作台前端控制）。
 */
@RestController
@RequestMapping("/api/merchant/goods")
public class MerchantGoodsController {

    private final MerchantGoodsService merchantGoodsService;

    public MerchantGoodsController(MerchantGoodsService merchantGoodsService) {
        this.merchantGoodsService = merchantGoodsService;
    }

    /**
     * 商品列表：按店铺范围检索。
     */
    @GetMapping("/list")
    public ApiResponse<List<Product>> list(@RequestParam(value = "shopId", required = false) Long shopId,
                                           @RequestParam(value = "keyword", required = false) String keyword) {
        CurrentUser user = CurrentUserHolder.require();
        return ApiResponse.ok(merchantGoodsService.list(user.getShopId(), shopId, keyword));
    }

    /**
     * 导出本店商品清单。
     */
    @GetMapping("/export")
    public ApiResponse<List<Product>> export() {
        CurrentUser user = CurrentUserHolder.require();
        return ApiResponse.ok(merchantGoodsService.export(user.getShopId()));
    }

    /**
     * 调整商品价格。
     */
    @PostMapping("/price")
    public ApiResponse<Void> price(@RequestBody @Valid PriceForm form) {
        CurrentUser user = CurrentUserHolder.require();
        merchantGoodsService.changePrice(user.getShopId(), form.getProductId(), form.getPriceCents());
        return ApiResponse.ok();
    }

    /**
     * 新建商品草稿。
     */
    @PostMapping("/create")
    public ApiResponse<Long> create(@RequestBody @Valid GoodsCreateForm form) {
        CurrentUser user = CurrentUserHolder.require();
        Long productId = merchantGoodsService.createDraft(user.getShopId(), form.getTitle(),
                form.getCategory(), form.getPriceCents(), form.getCostCents(), form.getDescription());
        return ApiResponse.ok(productId);
    }

    /**
     * 上下架切换。
     */
    @PostMapping("/shelf")
    public ApiResponse<Void> shelf(@RequestBody @Valid ShelfForm form) {
        CurrentUser user = CurrentUserHolder.require();
        merchantGoodsService.toggleShelf(user.getShopId(), form.getProductId(), form.getStatus());
        return ApiResponse.ok();
    }

    /**
     * 批量报价：按服务端价签为准，请求中的单价仅用于前端比对展示。
     */
    @PostMapping("/quote")
    public ApiResponse<QuoteResult> quote(@RequestBody @Valid QuoteForm form) {
        CurrentUser user = CurrentUserHolder.require();
        List<Product> shopGoods = merchantGoodsService.list(user.getShopId(), null, null);
        long totalCents = 0L;
        int lines = 0;
        for (QuoteItem item : form.getItems()) {
            Product product = null;
            for (Product candidate : shopGoods) {
                if (candidate.getId().equals(item.getProductId())) {
                    product = candidate;
                    break;
                }
            }
            if (product == null) {
                continue;
            }
            // 结算单价取服务端价签，请求中的参考单价仅用于前端比对展示
            totalCents += product.getPriceCents() * item.getQty();
            lines++;
        }
        return ApiResponse.ok(new QuoteResult(lines, totalCents));
    }

    public static class PriceForm {

        @NotNull(message = "商品不能为空")
        private Long productId;

        @NotNull(message = "价格不能为空")
        private Long priceCents;

        public Long getProductId() {
            return productId;
        }

        public void setProductId(Long productId) {
            this.productId = productId;
        }

        public Long getPriceCents() {
            return priceCents;
        }

        public void setPriceCents(Long priceCents) {
            this.priceCents = priceCents;
        }
    }

    public static class GoodsCreateForm {

        @NotBlank(message = "标题不能为空")
        private String title;

        @NotBlank(message = "类目不能为空")
        private String category;

        @NotNull(message = "售价不能为空")
        private Long priceCents;

        @NotNull(message = "成本不能为空")
        private Long costCents;

        private String description;

        public String getTitle() {
            return title;
        }

        public void setTitle(String title) {
            this.title = title;
        }

        public String getCategory() {
            return category;
        }

        public void setCategory(String category) {
            this.category = category;
        }

        public Long getPriceCents() {
            return priceCents;
        }

        public void setPriceCents(Long priceCents) {
            this.priceCents = priceCents;
        }

        public Long getCostCents() {
            return costCents;
        }

        public void setCostCents(Long costCents) {
            this.costCents = costCents;
        }

        public String getDescription() {
            return description;
        }

        public void setDescription(String description) {
            this.description = description;
        }
    }

    public static class ShelfForm {

        @NotNull(message = "商品不能为空")
        private Long productId;

        @NotNull(message = "状态不能为空")
        private Integer status;

        public Long getProductId() {
            return productId;
        }

        public void setProductId(Long productId) {
            this.productId = productId;
        }

        public Integer getStatus() {
            return status;
        }

        public void setStatus(Integer status) {
            this.status = status;
        }
    }

    public static class QuoteForm {

        @NotNull(message = "报价清单不能为空")
        private List<QuoteItem> items;

        public List<QuoteItem> getItems() {
            return items;
        }

        public void setItems(List<QuoteItem> items) {
            this.items = items;
        }
    }

    public static class QuoteItem {

        @NotNull(message = "商品不能为空")
        private Long productId;

        @NotNull(message = "数量不能为空")
        private Integer qty;

        /** 前端展示用的参考单价 */
        private Long clientPriceCents;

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

        public Long getClientPriceCents() {
            return clientPriceCents;
        }

        public void setClientPriceCents(Long clientPriceCents) {
            this.clientPriceCents = clientPriceCents;
        }
    }

    public static class QuoteResult {

        private final int lines;
        private final long totalCents;

        public QuoteResult(int lines, long totalCents) {
            this.lines = lines;
            this.totalCents = totalCents;
        }

        public int getLines() {
            return lines;
        }

        public long getTotalCents() {
            return totalCents;
        }
    }
}
