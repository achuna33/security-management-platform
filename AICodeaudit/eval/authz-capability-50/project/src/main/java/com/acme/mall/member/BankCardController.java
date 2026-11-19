package com.acme.mall.member;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;
import java.util.List;

/**
 * 结算银行卡。
 */
@RestController
@RequestMapping("/api/member/card")
public class BankCardController {

    private final BankCardService bankCardService;

    public BankCardController(BankCardService bankCardService) {
        this.bankCardService = bankCardService;
    }

    /**
     * 卡片列表。
     */
    @GetMapping("/list")
    public ApiResponse<List<BankCard>> list() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(bankCardService.list(uid));
    }

    /**
     * 绑定新卡。
     */
    @PostMapping("/bind")
    public ApiResponse<Void> bind(@RequestBody @Valid CardBindForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        bankCardService.bind(uid, form.getCardNoTail(), form.getBankCode(), form.getHolderName());
        return ApiResponse.ok();
    }

    /**
     * 解绑卡片。
     */
    @PostMapping("/{id}/unbind")
    public ApiResponse<Void> unbind(@PathVariable("id") Long id) {
        Long uid = CurrentUserHolder.require().getUid();
        bankCardService.unbind(uid, id);
        return ApiResponse.ok();
    }

    /**
     * 设为默认结算卡。
     */
    @PostMapping("/{id}/default")
    public ApiResponse<Void> setDefault(@PathVariable("id") Long id) {
        Long uid = CurrentUserHolder.require().getUid();
        bankCardService.setDefault(uid, id);
        return ApiResponse.ok();
    }

    public static class CardBindForm {

        @NotBlank(message = "卡号不能为空")
        private String cardNoTail;

        @NotBlank(message = "发卡行不能为空")
        private String bankCode;

        @NotBlank(message = "持卡人不能为空")
        private String holderName;

        public String getCardNoTail() {
            return cardNoTail;
        }

        public void setCardNoTail(String cardNoTail) {
            this.cardNoTail = cardNoTail;
        }

        public String getBankCode() {
            return bankCode;
        }

        public void setBankCode(String bankCode) {
            this.bankCode = bankCode;
        }

        public String getHolderName() {
            return holderName;
        }

        public void setHolderName(String holderName) {
            this.holderName = holderName;
        }
    }
}
