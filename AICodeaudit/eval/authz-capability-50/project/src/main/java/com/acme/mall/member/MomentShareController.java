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
import javax.validation.constraints.NotNull;
import java.util.List;

/**
 * 动态分享链接。
 */
@RestController
@RequestMapping("/api/member/moment/share")
public class MomentShareController {

    private final MomentShareService momentShareService;

    public MomentShareController(MomentShareService momentShareService) {
        this.momentShareService = momentShareService;
    }

    /**
     * 创建分享链接。
     */
    @PostMapping("/create")
    public ApiResponse<String> create(@RequestBody @Valid ShareCreateForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        String ticket = momentShareService.create(uid, form.getMomentId(), form.getScope(), form.getTtlDays());
        return ApiResponse.ok(ticket);
    }

    /**
     * 我创建的分享。
     */
    @GetMapping("/mine")
    public ApiResponse<List<MomentShareTicket>> mine() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(momentShareService.mine(uid));
    }

    /**
     * 撤销分享。
     */
    @PostMapping("/{ticket}/cancel")
    public ApiResponse<Void> cancel(@PathVariable("ticket") String ticket) {
        Long uid = CurrentUserHolder.require().getUid();
        momentShareService.cancel(uid, ticket);
        return ApiResponse.ok();
    }

    /**
     * 打开分享的动态。
     */
    @GetMapping("/{ticket}/view")
    public ApiResponse<Moment> view(@PathVariable("ticket") String ticket) {
        return ApiResponse.ok(momentShareService.open(ticket));
    }

    public static class ShareCreateForm {

        @NotNull(message = "动态编号不能为空")
        private Long momentId;

        @NotNull(message = "分享范围不能为空")
        private Integer scope;

        private Integer ttlDays;

        public Long getMomentId() {
            return momentId;
        }

        public void setMomentId(Long momentId) {
            this.momentId = momentId;
        }

        public Integer getScope() {
            return scope;
        }

        public void setScope(Integer scope) {
            this.scope = scope;
        }

        public Integer getTtlDays() {
            return ttlDays;
        }

        public void setTtlDays(Integer ttlDays) {
            this.ttlDays = ttlDays;
        }
    }
}
