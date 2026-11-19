package com.acme.mall.member;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.PageResult;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotNull;
import java.util.List;

/**
 * 钱包：余额、账单、转账、客服调整。
 */
@RestController
@RequestMapping("/api/member/wallet")
public class WalletController {

    private final WalletService walletService;

    public WalletController(WalletService walletService) {
        this.walletService = walletService;
    }

    /**
     * 余额概览。
     */
    @GetMapping("/balance")
    public ApiResponse<WalletService.AssetSummary> balance() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(walletService.summary(uid));
    }

    /**
     * 账单流水。
     */
    @GetMapping("/statements")
    public ApiResponse<PageResult<WalletFlow>> statements(@RequestParam(defaultValue = "1") int page,
                                                          @RequestParam(defaultValue = "20") int size) {
        Long uid = CurrentUserHolder.require().getUid();
        List<WalletFlow> items = walletService.statements(uid, page, size);
        return ApiResponse.ok(PageResult.of(items, walletService.summary(uid).getFlowCount(), page, size));
    }

    /**
     * 站内转账（旧版对账页以链接方式对接）。
     */
    @GetMapping("/transfer")
    public ApiResponse<Void> transfer(@RequestParam("toUid") Long toUid,
                                      @RequestParam("amountCents") long amountCents) {
        Long uid = CurrentUserHolder.require().getUid();
        walletService.transfer(uid, toUid, amountCents);
        return ApiResponse.ok();
    }

    /**
     * 客服余额调整：入口在客服工作台菜单内。
     */
    @PostMapping("/adjust")
    public ApiResponse<Void> adjust(@RequestBody @Valid AdjustForm form) {
        walletService.adjust(form.getUid(), form.getAmountCents(), form.getReason());
        return ApiResponse.ok();
    }

    public static class AdjustForm {

        @NotNull(message = "目标会员不能为空")
        private Long uid;

        @NotNull(message = "调整金额不能为空")
        private Long amountCents;

        private String reason;

        public Long getUid() {
            return uid;
        }

        public void setUid(Long uid) {
            this.uid = uid;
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
}
