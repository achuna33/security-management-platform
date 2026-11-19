package com.acme.mall.ops;

import com.acme.mall.auth.RoleGate;
import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.common.IntranetGuard;
import com.acme.mall.order.OrderMapper;
import com.acme.mall.order.RefundCase;
import com.acme.mall.order.RefundMapper;
import com.acme.mall.promo.PromoIssueService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;
import javax.validation.Valid;
import javax.validation.constraints.NotEmpty;
import javax.validation.constraints.NotNull;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 运维工作台：任务、缓存观察、报表与补偿发券。
 */
@RestController
@RequestMapping("/api/ops")
public class OpsController {

    private final RefundMapper refundMapper;
    private final OrderMapper orderMapper;
    private final IntranetGuard intranetGuard;
    private final PromoIssueService promoIssueService;

    public OpsController(RefundMapper refundMapper,
                         OrderMapper orderMapper,
                         IntranetGuard intranetGuard,
                         PromoIssueService promoIssueService) {
        this.refundMapper = refundMapper;
        this.orderMapper = orderMapper;
        this.intranetGuard = intranetGuard;
        this.promoIssueService = promoIssueService;
    }

    /**
     * 待处理任务：售后队列视角。
     */
    @GetMapping("/tasks")
    @RoleGate({"OPS", "ADMIN"})
    public ApiResponse<List<RefundCase>> tasks(@RequestParam(defaultValue = "1") int page,
                                               @RequestParam(defaultValue = "20") int size) {
        return ApiResponse.ok(refundMapper.pageByStatus(0, Math.max(0, page - 1) * size, size));
    }

    /**
     * 本地缓存观察页（值班排查用）。
     */
    @GetMapping("/cache")
    public ApiResponse<Map<String, Object>> cache() {
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("tokenCacheSize", 1024);
        snapshot.put("productCacheHitRate", "0.87");
        snapshot.put("storageBaseDir", System.getProperty("mall.storage", "/data/mall/files"));
        snapshot.put("pendingRefunds", refundMapper.countAll());
        return ApiResponse.ok(snapshot);
    }

    /**
     * 配置刷新。
     */
    @PostMapping("/config-refresh")
    @RoleGate({"OPS", "ADMIN"})
    public ApiResponse<String> configRefresh() {
        return ApiResponse.ok("配置刷新任务已提交");
    }

    /**
     * 运行环境概览。
     */
    @GetMapping("/env")
    @RoleGate({"OPS", "ADMIN"})
    public ApiResponse<Map<String, String>> env() {
        Map<String, String> env = new LinkedHashMap<String, String>();
        env.put("javaVersion", System.getProperty("java.version"));
        env.put("zone", System.getProperty("user.timezone"));
        return ApiResponse.ok(env);
    }

    /**
     * 单个定向补发：服务层发放方法标注管理员角色，经代理调用时注解生效。
     */
    @PostMapping("/promo/grant-single")
    @RoleGate({"OPS", "ADMIN"})
    public ApiResponse<Integer> grantSingle(@RequestBody @Valid GrantSingleForm form) {
        return ApiResponse.ok(promoIssueService.grantCoupon(form.getCouponId(), form.getUid()));
    }

    /**
     * 名单批量补发。
     */
    @PostMapping("/promo/grant-all")
    @RoleGate({"OPS", "ADMIN"})
    public ApiResponse<Integer> grantAll(@RequestBody @Valid GrantAllForm form) {
        return ApiResponse.ok(promoIssueService.grantToAll(form.getCouponId(), form.getUids()));
    }

    /**
     * 办公网日报：仅办公网来源可访问。
     */
    @GetMapping("/report/intranet")
    public ApiResponse<Map<String, Object>> intranetReport(HttpServletRequest request) {
        if (!intranetGuard.fromOffice(request)) {
            throw new BizException(ErrorCode.NO_ACCESS, "报表仅限办公网访问");
        }
        Map<String, Object> digest = new LinkedHashMap<String, Object>();
        digest.put("totalOrders", orderMapper.countAll());
        digest.put("totalRefunds", refundMapper.countAll());
        return ApiResponse.ok(digest);
    }

    /**
     * 对外运营指标（脱敏聚合值）。
     */
    @GetMapping("/report/metrics")
    public ApiResponse<Map<String, Object>> metrics() {
        Map<String, Object> metrics = new LinkedHashMap<String, Object>();
        metrics.put("orderGrowth", "0.12");
        metrics.put("refundRate", "0.03");
        return ApiResponse.ok(metrics);
    }

    public static class GrantSingleForm {

        @NotNull(message = "券编号不能为空")
        private Long couponId;

        @NotNull(message = "会员不能为空")
        private Long uid;

        public Long getCouponId() {
            return couponId;
        }

        public void setCouponId(Long couponId) {
            this.couponId = couponId;
        }

        public Long getUid() {
            return uid;
        }

        public void setUid(Long uid) {
            this.uid = uid;
        }
    }

    public static class GrantAllForm {

        @NotNull(message = "券编号不能为空")
        private Long couponId;

        @NotEmpty(message = "会员名单不能为空")
        private List<Long> uids;

        public Long getCouponId() {
            return couponId;
        }

        public void setCouponId(Long couponId) {
            this.couponId = couponId;
        }

        public List<Long> getUids() {
            return uids;
        }

        public void setUids(List<Long> uids) {
            this.uids = uids;
        }
    }
}
