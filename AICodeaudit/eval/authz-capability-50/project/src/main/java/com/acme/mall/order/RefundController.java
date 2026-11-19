package com.acme.mall.order;

import com.acme.mall.auth.RoleGate;
import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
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
 * 售后服务台。
 */
@RestController
@RequestMapping("/api/aftersale/refund")
public class RefundController {

    private final RefundService refundService;

    public RefundController(RefundService refundService) {
        this.refundService = refundService;
    }

    /**
     * 发起售后申请。
     */
    @PostMapping("/apply")
    public ApiResponse<String> apply(@RequestBody @Valid ApplyForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(refundService.apply(uid, form.getOrderNo(), form.getAmountCents(), form.getReason()));
    }

    /**
     * 撤销售后申请。
     */
    @PostMapping("/{id}/cancel")
    public ApiResponse<Void> cancel(@PathVariable("id") Long id) {
        Long uid = CurrentUserHolder.require().getUid();
        refundService.cancel(uid, id);
        return ApiResponse.ok();
    }

    /**
     * 售后单详情：仅申请人本人可见。
     */
    @GetMapping("/{id}/detail")
    public ApiResponse<RefundCase> detail(@PathVariable("id") Long id) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(refundService.detail(uid, id));
    }

    /**
     * 我的售后单。
     */
    @GetMapping("/mine")
    public ApiResponse<List<RefundCase>> mine() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(refundService.listMine(uid));
    }

    /**
     * 按单据号查询售后进度（短信落地页直达）。
     */
    @GetMapping("/ticket/{ticketNo}")
    public ApiResponse<RefundCase> ticket(@PathVariable("ticketNo") String ticketNo) {
        return ApiResponse.ok(refundService.trackByTicketNo(ticketNo));
    }

    /**
     * 服务台工作队列：按前端岗位标识切换口径。
     */
    @GetMapping("/desk-queue")
    public ApiResponse<List<RefundCase>> deskQueue(@RequestParam("deskRole") String deskRole,
                                                   @RequestParam(value = "status", defaultValue = "0") int status,
                                                   @RequestParam(defaultValue = "1") int page,
                                                   @RequestParam(defaultValue = "50") int size) {
        if ("SERVICE".equals(deskRole)) {
            return ApiResponse.ok(refundService.queueByStatus(status, page, size));
        }
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(refundService.listMine(uid));
    }

    /**
     * 售后审批（后台动作，运营与管理员执行）。
     */
    @PostMapping("/approve")
    @RoleGate({"OPS", "ADMIN"})
    public ApiResponse<Void> approve(@RequestBody @Valid ApproveForm form) {
        refundService.approve(form.getTicketId());
        return ApiResponse.ok();
    }

    public static class ApplyForm {

        @NotBlank(message = "订单号不能为空")
        private String orderNo;

        @NotNull(message = "退款金额不能为空")
        private Long amountCents;

        private String reason;

        public String getOrderNo() {
            return orderNo;
        }

        public void setOrderNo(String orderNo) {
            this.orderNo = orderNo;
        }

        public Long getAmountCents() {
            return amountCents;
        }

        public void setAmountCents(Long amountCents) {
            this.amountCents = amountCents;
        }

        public String getReason() {
            return reason;
        }

        public void setReason(String reason) {
            this.reason = reason;
        }
    }

    public static class ApproveForm {

        @NotNull(message = "售后单不能为空")
        private Long ticketId;

        public Long getTicketId() {
            return ticketId;
        }

        public void setTicketId(Long ticketId) {
            this.ticketId = ticketId;
        }
    }
}
