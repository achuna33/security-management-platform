package com.acme.mall.member;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/**
 * 动态分享：生成分享凭证、按凭证打开动态。
 */
@Service
public class MomentShareService {

    private final ShareTicketMapper shareTicketMapper;
    private final MomentMapper momentMapper;

    public MomentShareService(ShareTicketMapper shareTicketMapper, MomentMapper momentMapper) {
        this.shareTicketMapper = shareTicketMapper;
        this.momentMapper = momentMapper;
    }

    /**
     * 创建分享：仅动态发布者本人可创建，凭证默认 7 天内可打开。
     */
    public String create(Long operatorUid, Long momentId, int scope, int ttlDays) {
        Moment moment = momentMapper.findById(momentId);
        if (moment == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "动态不存在");
        }
        if (!moment.getUid().equals(operatorUid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "只能分享本人的动态");
        }
        MomentShareTicket ticket = new MomentShareTicket();
        ticket.setTicket(UUID.randomUUID().toString().replace("-", ""));
        ticket.setMomentId(momentId);
        ticket.setCreatorUid(operatorUid);
        ticket.setScope(scope);
        ticket.setExpireAt(LocalDateTime.now().plusDays(Math.max(1, ttlDays)));
        ticket.setRevoked(0);
        shareTicketMapper.insert(ticket);
        return ticket.getTicket();
    }

    /**
     * 我创建的分享。
     */
    public List<MomentShareTicket> mine(Long uid) {
        return shareTicketMapper.listByCreator(uid);
    }

    /**
     * 撤销分享。
     */
    public void cancel(Long uid, String ticket) {
        shareTicketMapper.revokeByCreator(ticket, uid);
    }

    /**
     * 按凭证打开动态。
     */
    public Moment open(String ticket) {
        MomentShareTicket shareTicket = shareTicketMapper.findByTicket(ticket);
        if (shareTicket == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "分享不存在");
        }
        Moment moment = momentMapper.findById(shareTicket.getMomentId());
        if (moment == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "动态已删除");
        }
        return moment;
    }
}
