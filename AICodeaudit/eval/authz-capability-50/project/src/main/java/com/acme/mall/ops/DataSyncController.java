package com.acme.mall.ops;

import com.acme.mall.auth.RoleGate;
import com.acme.mall.common.ApiResponse;
import com.acme.mall.member.Member;
import com.acme.mall.member.MemberMapper;
import com.acme.mall.product.ProductMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotEmpty;
import javax.validation.constraints.NotNull;
import java.util.List;

/**
 * 外部系统同步通道：ERP 夜间落价、CRM 会员下行、WMS 库存上行。
 */
@RestController
public class DataSyncController {

    private static final Logger log = LoggerFactory.getLogger(DataSyncController.class);

    private final MemberMapper memberMapper;
    private final ProductMapper productMapper;

    public DataSyncController(MemberMapper memberMapper, ProductMapper productMapper) {
        this.memberMapper = memberMapper;
        this.productMapper = productMapper;
    }

    /**
     * ERP 批量落价：部署之初独立的 ERP 网关前缀。
     */
    @PostMapping("/mapi/product/price-batch")
    public ApiResponse<Integer> erpPriceBatch(@RequestBody @Valid PriceBatchForm form) {
        int applied = 0;
        for (PriceLine line : form.getLines()) {
            applied += productMapper.updatePrice(line.getProductId(), line.getPriceCents());
        }
        log.info("erp price batch applied, count={}", applied);
        return ApiResponse.ok(applied);
    }

    /**
     * 会员资料下行：CRM 侧夜间全量拉取（内部通道）。
     */
    @PostMapping("/api/inner/member-pull")
    public ApiResponse<List<Member>> memberPull(@RequestBody @Valid PullForm form) {
        return ApiResponse.ok(memberMapper.listRecent(form.getLimit()));
    }

    /**
     * 库存价格上行：WMS 按商品条目推送（内部通道）。
     */
    @PostMapping("/api/inner/stock-push")
    @RoleGate({"OPS"})
    public ApiResponse<Integer> stockPush(@RequestBody @Valid PriceBatchForm form) {
        int applied = 0;
        for (PriceLine line : form.getLines()) {
            applied += productMapper.updatePrice(line.getProductId(), line.getPriceCents());
        }
        log.info("wms stock push applied, count={}", applied);
        return ApiResponse.ok(applied);
    }

    /**
     * 订单状态回流占位（内部通道）。
     */
    @PostMapping("/api/inner/order-status")
    @RoleGate({"OPS"})
    public ApiResponse<String> orderStatus() {
        return ApiResponse.ok("received");
    }

    public static class PullForm {

        private Integer limit;

        public Integer getLimit() {
            return limit;
        }

        public void setLimit(Integer limit) {
            this.limit = limit;
        }
    }

    public static class PriceBatchForm {

        @NotEmpty(message = "价格清单不能为空")
        private List<PriceLine> lines;

        public List<PriceLine> getLines() {
            return lines;
        }

        public void setLines(List<PriceLine> lines) {
            this.lines = lines;
        }
    }

    public static class PriceLine {

        @NotNull(message = "商品编号不能为空")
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
}
