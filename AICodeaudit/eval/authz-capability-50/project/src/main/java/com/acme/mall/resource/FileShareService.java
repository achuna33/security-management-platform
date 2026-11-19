package com.acme.mall.resource;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * 文件分享：带时效与范围的凭证发放。
 */
@Service
public class FileShareService {

    private final FileShareMapper fileShareMapper;
    private final FileMapper fileMapper;

    public FileShareService(FileShareMapper fileShareMapper, FileMapper fileMapper) {
        this.fileShareMapper = fileShareMapper;
        this.fileMapper = fileMapper;
    }

    /**
     * 创建分享：仅文件归属人可分享，凭证默认 24 小时内可打开。
     */
    public String create(Long operatorUid, String fileKey, Long scopeUid, int ttlHours) {
        FileObject fileObject = fileMapper.findByKey(fileKey);
        if (fileObject == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "文件不存在");
        }
        if (!fileObject.getOwnerUid().equals(operatorUid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅文件归属人可创建分享");
        }
        FileShareTicket ticket = new FileShareTicket();
        ticket.setTicket("FS" + UUID.randomUUID().toString().replace("-", ""));
        ticket.setFileKey(fileKey);
        ticket.setCreatorUid(operatorUid);
        ticket.setScopeUid(scopeUid);
        ticket.setExpireAt(LocalDateTime.now().plusHours(Math.max(1, ttlHours)));
        ticket.setRevoked(0);
        fileShareMapper.insert(ticket);
        return ticket.getTicket();
    }

    /**
     * 打开分享：校验撤销状态、有效期与指定范围。
     */
    public String fileKeyOf(Long openerUid, String ticket) {
        FileShareTicket shareTicket = fileShareMapper.findByTicket(ticket);
        if (shareTicket == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "分享不存在");
        }
        if (shareTicket.getRevoked() != null && shareTicket.getRevoked() == 1) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "分享已撤销");
        }
        if (shareTicket.getExpireAt() == null || shareTicket.getExpireAt().isBefore(LocalDateTime.now())) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "分享已过期");
        }
        if (shareTicket.getScopeUid() != null && !shareTicket.getScopeUid().equals(openerUid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "分享仅对指定会员开放");
        }
        return shareTicket.getFileKey();
    }

    /**
     * 撤销分享。
     */
    public void cancel(Long operatorUid, String ticket) {
        fileShareMapper.revoke(ticket, operatorUid);
    }
}
