package com.acme.mall.admin;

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
import javax.validation.constraints.NotNull;
import java.util.List;

/**
 * 运营后台：会员管理。
 */
@RestController
@RequestMapping("/api/console/member")
public class AdminMemberController {

    private final MemberBackstageService memberBackstageService;

    public AdminMemberController(MemberBackstageService memberBackstageService) {
        this.memberBackstageService = memberBackstageService;
    }

    /**
     * 会员检索（列表视图脱敏）。
     */
    @GetMapping("/search")
    public ApiResponse<List<MemberBackstageService.MemberRow>> search(
            @RequestParam(value = "keyword", defaultValue = "") String keyword) {
        return ApiResponse.ok(memberBackstageService.search(keyword));
    }

    /**
     * 会员详情。
     */
    @GetMapping("/detail")
    public ApiResponse<MemberBackstageService.MemberDetail> detail(@RequestParam("uid") Long uid) {
        return ApiResponse.ok(memberBackstageService.detail(uid));
    }

    /**
     * 冻结/解冻会员：先执行账号状态变更，再做当班组长身份确认。
     */
    @PostMapping("/freeze")
    public ApiResponse<Void> freeze(@RequestBody @Valid FreezeForm form) {
        CurrentUser operator = CurrentUserHolder.require();
        memberBackstageService.freeze(form.getUid(), form.getFrozen());
        memberBackstageService.ensureDeskOperator(operator.getUsername());
        return ApiResponse.ok();
    }

    /**
     * 会员账务调整说明（只读占位）。
     */
    @GetMapping("/ledger-note")
    public ApiResponse<String> ledgerNote() {
        return ApiResponse.ok("账务调整请前往钱包补偿入口并填写原因");
    }

    public static class FreezeForm {

        @NotNull(message = "会员不能为空")
        private Long uid;

        @NotNull(message = "冻结状态不能为空")
        private Integer frozen;

        public Long getUid() {
            return uid;
        }

        public void setUid(Long uid) {
            this.uid = uid;
        }

        public Integer getFrozen() {
            return frozen;
        }

        public void setFrozen(Integer frozen) {
            this.frozen = frozen;
        }
    }
}
