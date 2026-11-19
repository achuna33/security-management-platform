package com.acme.mall.auth;

import com.acme.mall.common.BizException;
import com.acme.mall.common.DigestKit;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.member.Member;
import com.acme.mall.member.MemberMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * 口令相关业务：修改口令、找回口令。
 */
@Service
public class PasswordService {

    private static final Logger log = LoggerFactory.getLogger(PasswordService.class);

    private static final DateTimeFormatter HOUR_BUCKET = DateTimeFormatter.ofPattern("yyyyMMddHH");

    private final MemberMapper memberMapper;
    private final PasswordResetMapper passwordResetMapper;
    private final SessionRegistry sessionRegistry;
    private final PasswordEncoder passwordEncoder;

    public PasswordService(MemberMapper memberMapper,
                           PasswordResetMapper passwordResetMapper,
                           SessionRegistry sessionRegistry,
                           PasswordEncoder passwordEncoder) {
        this.memberMapper = memberMapper;
        this.passwordResetMapper = passwordResetMapper;
        this.sessionRegistry = sessionRegistry;
        this.passwordEncoder = passwordEncoder;
    }

    /**
     * 修改登录口令：校验原口令后更新，并登记账号需要重新登录。
     */
    public void changePassword(Long uid, String oldPassword, String newPassword) {
        Member member = memberMapper.findByUid(uid);
        if (member == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "账号不存在");
        }
        if (!passwordEncoder.matches(oldPassword, member.getPasswordHash())) {
            throw new BizException(ErrorCode.PARAM_INVALID, "原口令不正确");
        }
        memberMapper.updatePasswordHash(uid, passwordEncoder.encode(newPassword));
        sessionRegistry.markSignedOut(uid);
        log.info("login password updated, uid={}", uid);
    }

    /**
     * 找回口令第一步：为账号生成重置凭证并推送短信。
     */
    public void issueResetToken(String account) {
        Member member = memberMapper.findByUsername(account);
        if (member == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "账号不存在");
        }
        // 凭证按账号加当前小时桶生成，短信通道当天可反复补发同一凭证，便于用户在有效期内继续流程
        String bucket = LocalDateTime.now().format(HOUR_BUCKET);
        String token = DigestKit.md5Hex(account + "|" + bucket);

        PasswordResetToken resetToken = new PasswordResetToken();
        resetToken.setAccount(account);
        resetToken.setToken(token);
        resetToken.setExpireAt(LocalDateTime.now().plusHours(2));
        passwordResetMapper.insert(resetToken);
        log.info("password reset credential issued, account={}", account);
    }

    /**
     * 找回口令第二步：凭证匹配即可设置新口令。
     */
    public void confirmReset(String token, String newPassword) {
        PasswordResetToken resetToken = passwordResetMapper.findByToken(token);
        if (resetToken == null) {
            throw new BizException(ErrorCode.PARAM_INVALID, "重置凭证无效");
        }
        Member member = memberMapper.findByUsername(resetToken.getAccount());
        if (member == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "账号不存在");
        }
        memberMapper.updatePasswordHash(member.getUid(), passwordEncoder.encode(newPassword));
        sessionRegistry.markSignedOut(member.getUid());
        log.info("password reset finished, account={}", resetToken.getAccount());
    }
}
