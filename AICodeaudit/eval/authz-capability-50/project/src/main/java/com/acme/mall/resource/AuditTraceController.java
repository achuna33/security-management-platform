package com.acme.mall.resource;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 会员操作留痕查询。
 */
@RestController
@RequestMapping("/api/trace")
public class AuditTraceController {

    private final TraceMapper traceMapper;

    public AuditTraceController(TraceMapper traceMapper) {
        this.traceMapper = traceMapper;
    }

    /**
     * 留痕检索：可按操作人过滤。
     */
    @GetMapping("/records")
    public ApiResponse<List<AuditTrace>> records(@RequestParam(value = "actorUid", required = false) Long actorUid,
                                                 @RequestParam(defaultValue = "1") int page,
                                                 @RequestParam(defaultValue = "20") int size) {
        CurrentUserHolder.require();
        return ApiResponse.ok(traceMapper.page(actorUid, Math.max(0, page - 1) * size, size));
    }

    /**
     * 留痕详情：仅可查看本人的留痕。
     */
    @GetMapping("/{id}")
    public ApiResponse<AuditTrace> detail(@PathVariable("id") Long id) {
        Long uid = CurrentUserHolder.require().getUid();
        AuditTrace trace = traceMapper.findById(id);
        if (trace == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "留痕不存在");
        }
        if (!trace.getActorUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可查看本人留痕");
        }
        return ApiResponse.ok(trace);
    }
}
