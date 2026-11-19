package com.acme.mall.member;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.DeleteMapping;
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
 * 会员动态。
 */
@RestController
@RequestMapping("/api/member/moment")
public class MomentController {

    private final MomentService momentService;

    public MomentController(MomentService momentService) {
        this.momentService = momentService;
    }

    /**
     * 发布动态。
     */
    @PostMapping("/post")
    public ApiResponse<Void> post(@RequestBody @Valid MomentPostForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        momentService.post(uid, form.getContent(), form.getVisibility());
        return ApiResponse.ok();
    }

    /**
     * 动态广场。
     */
    @GetMapping("/plaza")
    public ApiResponse<List<Moment>> plaza(@RequestParam(defaultValue = "1") int page,
                                           @RequestParam(defaultValue = "20") int size) {
        return ApiResponse.ok(momentService.plaza(page, size));
    }

    /**
     * 某会员的动态时间线。
     */
    @GetMapping("/of/{memberId}")
    public ApiResponse<List<Moment>> timelineOf(@PathVariable("memberId") Long memberId,
                                                @RequestParam(defaultValue = "1") int page,
                                                @RequestParam(defaultValue = "20") int size) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(momentService.timelineOf(memberId, uid, page, size));
    }

    /**
     * 动态详情。
     */
    @GetMapping("/{id}")
    public ApiResponse<Moment> detail(@PathVariable("id") Long id) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(momentService.detail(id, uid));
    }

    /**
     * 删除本人动态。
     */
    @DeleteMapping("/{id}")
    public ApiResponse<Void> remove(@PathVariable("id") Long id) {
        Long uid = CurrentUserHolder.require().getUid();
        momentService.remove(uid, id);
        return ApiResponse.ok();
    }

    public static class MomentPostForm {

        @NotBlank(message = "内容不能为空")
        private String content;

        @NotNull(message = "可见范围不能为空")
        private Integer visibility;

        public String getContent() {
            return content;
        }

        public void setContent(String content) {
            this.content = content;
        }

        public Integer getVisibility() {
            return visibility;
        }

        public void setVisibility(Integer visibility) {
            this.visibility = visibility;
        }
    }
}
