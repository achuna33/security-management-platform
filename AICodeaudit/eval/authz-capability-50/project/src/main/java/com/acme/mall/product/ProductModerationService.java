package com.acme.mall.product;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

/**
 * 商品审核。
 */
@Service
public class ProductModerationService {

    private final ModerationMapper moderationMapper;
    private final ProductMapper productMapper;

    public ProductModerationService(ModerationMapper moderationMapper, ProductMapper productMapper) {
        this.moderationMapper = moderationMapper;
        this.productMapper = productMapper;
    }

    /**
     * 待审队列：带商品摘要，供工作台预览。
     */
    public List<PendingTaskView> pendingTasks(int page, int size) {
        List<ModerationTask> tasks = moderationMapper.pagePending(Math.max(0, page - 1) * size, size);
        List<PendingTaskView> views = new ArrayList<PendingTaskView>();
        for (ModerationTask task : tasks) {
            Product product = productMapper.findById(task.getProductId());
            views.add(new PendingTaskView(task, product));
        }
        return views;
    }

    /**
     * 审核通过：商品转在售。
     */
    public void approve(Long taskId, String note) {
        ModerationTask task = requireTask(taskId);
        moderationMapper.updateStatus(taskId, 1, note);
        productMapper.updateStatus(task.getProductId(), 1);
    }

    /**
     * 审核驳回。
     */
    public void reject(Long taskId, String note) {
        requireTask(taskId);
        moderationMapper.updateStatus(taskId, 2, note);
    }

    /**
     * 某商品的审核历史。
     */
    public List<ModerationTask> history(Long productId) {
        return moderationMapper.listByProduct(productId);
    }

    private ModerationTask requireTask(Long taskId) {
        List<ModerationTask> all = moderationMapper.pagePending(0, 1000);
        for (ModerationTask task : all) {
            if (task.getId().equals(taskId)) {
                return task;
            }
        }
        throw new BizException(ErrorCode.NOT_FOUND, "审核任务不存在");
    }

    /**
     * 待审条目视图：含商品价格与成本摘要。
     */
    public static class PendingTaskView {

        private Long taskId;
        private Long productId;
        private String title;
        private Long priceCents;
        private Long costCents;
        private String note;

        public PendingTaskView(ModerationTask task, Product product) {
            this.taskId = task.getId();
            this.productId = task.getProductId();
            this.note = task.getNote();
            if (product != null) {
                this.title = product.getTitle();
                this.priceCents = product.getPriceCents();
                this.costCents = product.getCostCents();
            }
        }

        public Long getTaskId() {
            return taskId;
        }

        public Long getProductId() {
            return productId;
        }

        public String getTitle() {
            return title;
        }

        public Long getPriceCents() {
            return priceCents;
        }

        public Long getCostCents() {
            return costCents;
        }

        public String getNote() {
            return note;
        }
    }
}
