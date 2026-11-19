package com.acme.mall.product;

import com.acme.mall.auth.RoleGate;
import com.acme.mall.common.ApiResponse;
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
 * 商品审核工作台。
 */
@RestController
@RequestMapping("/api/product/moderation")
public class ProductModerationController {

    private final ProductModerationService moderationService;

    public ProductModerationController(ProductModerationService moderationService) {
        this.moderationService = moderationService;
    }

    /**
     * 待审队列：会员端预览与管理员抽查共用入口。
     */
    @GetMapping("/pending")
    @RoleGate({"USER", "ADMIN"})
    public ApiResponse<List<ProductModerationService.PendingTaskView>> pending(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "20") int size) {
        return ApiResponse.ok(moderationService.pendingTasks(page, size));
    }

    /**
     * 审核通过。
     */
    @PostMapping("/approve")
    @RoleGate({"REVIEWER", "ADMIN"})
    public ApiResponse<Void> approve(@RequestBody @Valid TaskActionForm form) {
        moderationService.approve(form.getTaskId(), form.getNote());
        return ApiResponse.ok();
    }

    /**
     * 审核驳回。
     */
    @PostMapping("/reject")
    @RoleGate({"REVIEWER", "ADMIN"})
    public ApiResponse<Void> reject(@RequestBody @Valid TaskActionForm form) {
        moderationService.reject(form.getTaskId(), form.getNote());
        return ApiResponse.ok();
    }

    /**
     * 审核历史。
     */
    @GetMapping("/history")
    @RoleGate({"REVIEWER", "ADMIN"})
    public ApiResponse<List<ModerationTask>> history(@RequestParam("productId") Long productId) {
        return ApiResponse.ok(moderationService.history(productId));
    }

    public static class TaskActionForm {

        @NotNull(message = "任务编号不能为空")
        private Long taskId;

        private String note;

        public Long getTaskId() {
            return taskId;
        }

        public void setTaskId(Long taskId) {
            this.taskId = taskId;
        }

        public String getNote() {
            return note;
        }

        public void setNote(String note) {
            this.note = note;
        }
    }
}
