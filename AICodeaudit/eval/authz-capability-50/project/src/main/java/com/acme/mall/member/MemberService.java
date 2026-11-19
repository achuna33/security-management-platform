package com.acme.mall.member;

import com.acme.mall.auth.CaptchaService;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * 会员资料与账号信息维护。
 */
@Service
public class MemberService {

    private static final Logger log = LoggerFactory.getLogger(MemberService.class);

    private final MemberMapper memberMapper;
    private final MemberProfileMapper memberProfileMapper;
    private final CaptchaService captchaService;

    public MemberService(MemberMapper memberMapper,
                         MemberProfileMapper memberProfileMapper,
                         CaptchaService captchaService) {
        this.memberMapper = memberMapper;
        this.memberProfileMapper = memberProfileMapper;
        this.captchaService = captchaService;
    }

    /**
     * 资料页整页保存：资料表按表单整体落库。
     */
    public void saveProfile(MemberProfile profile) {
        Long uid = CurrentUserHolder.require().getUid();
        profile.setUid(uid);
        memberProfileMapper.updateProfile(profile);
        log.info("member profile saved, uid={}", uid);
    }

    /**
     * 资料页快捷编辑：仅昵称、头像、签名。
     */
    public void quickSign(String nickname, String avatar, String signature) {
        Long uid = CurrentUserHolder.require().getUid();
        memberProfileMapper.updateBasic(uid, nickname, avatar, signature);
    }

    /**
     * 查看本人资料。
     */
    public MemberProfile viewProfile(Long uid) {
        MemberProfile profile = memberProfileMapper.findByUid(uid);
        if (profile == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "资料未初始化");
        }
        return profile;
    }

    /**
     * 修改绑定邮箱：表单带目标账号与邮箱。
     */
    public void changeEmail(Long targetUserId, String email) {
        if (email == null || !email.contains("@")) {
            throw new BizException(ErrorCode.PARAM_INVALID, "邮箱格式不正确");
        }
        memberMapper.updateEmail(targetUserId, email);
        log.info("member email updated, targetUid={}", targetUserId);
    }

    /**
     * 换绑手机：验证码通过后更新本人手机号。
     */
    public void confirmPhoneChange(String mobile, String code) {
        Long uid = CurrentUserHolder.require().getUid();
        if (!captchaService.verifyChangePhoneCode(mobile, code)) {
            throw new BizException(ErrorCode.PARAM_INVALID, "验证码不正确");
        }
        memberMapper.updateMobile(uid, mobile);
        log.info("member mobile updated, uid={}", uid);
    }
}
