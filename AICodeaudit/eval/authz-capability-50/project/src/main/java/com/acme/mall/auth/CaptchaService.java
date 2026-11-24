package com.acme.mall.auth;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 短信验证码发送与核销。
 */
@Service
public class CaptchaService {

    private static final Logger log = LoggerFactory.getLogger(CaptchaService.class);

    /** 登录验证码单手机号每日发送上限 */
    private static final int LOGIN_DAILY_LIMIT = 5;
    private static final int LOGIN_VERIFY_MAX_ATTEMPTS = 5;
    /** 登录验证码逐条计数的连续输错次数（验证码 id → 次数）。 */
    private final ConcurrentHashMap<Long, AtomicInteger> loginWrongCounts = new ConcurrentHashMap<Long, AtomicInteger>();

    private static final int EXPIRE_MINUTES = 5;

    public static final String SCENE_LOGIN = "LOGIN";
    public static final String SCENE_PHONE_CHANGE = "PHONE_CHANGE";

    private final CaptchaMapper captchaMapper;
    private final TokenKit tokenKit;

    public CaptchaService(CaptchaMapper captchaMapper, TokenKit tokenKit) {
        this.captchaMapper = captchaMapper;
        this.tokenKit = tokenKit;
    }

    /**
     * 登录验证码：按手机号做每日次数限制。
     */
    public void sendLoginCode(String mobile) {
        int sentToday = captchaMapper.countTodayByMobile(mobile);
        if (sentToday >= LOGIN_DAILY_LIMIT) {
            throw new BizException(ErrorCode.TOO_MANY, "该手机号今日验证码发送次数已达上限");
        }
        saveCode(mobile, SCENE_LOGIN);
    }

    /**
     * 核销登录验证码：校验有效期与内容，成功后立即作废，避免同一验证码重复使用。
     */
    public void verifyLoginCode(String mobile, String code) {
        CaptchaMessage latest = captchaMapper.findLatestUnused(mobile, SCENE_LOGIN);
        if (latest == null) {
            throw new BizException(ErrorCode.PARAM_INVALID, "验证码不存在或已使用");
        }
        if (latest.getExpireAt().isBefore(LocalDateTime.now())) {
            throw new BizException(ErrorCode.PARAM_INVALID, "验证码已过期");
        }
        if (!latest.getCode().equals(code)) {
            // 同一条验证码连续输错达到上限即作废，需重新获取后再试
            int wrong = loginWrongCounts.computeIfAbsent(latest.getId(), id -> new AtomicInteger()).incrementAndGet();
            if (wrong >= LOGIN_VERIFY_MAX_ATTEMPTS) {
                captchaMapper.markUsed(latest.getId());
                loginWrongCounts.remove(latest.getId());
                throw new BizException(ErrorCode.TOO_MANY, "验证码错误次数过多，已失效，请重新获取");
            }
            throw new BizException(ErrorCode.PARAM_INVALID, "验证码不正确");
        }
        loginWrongCounts.remove(latest.getId());
        captchaMapper.markUsed(latest.getId());
    }

    /**
     * 换绑手机验证码：换机场景复用同一验证码通道。
     */
    public void sendChangePhoneCode(String mobile) {
        saveCode(mobile, SCENE_PHONE_CHANGE);
    }

    /**
     * 核销换绑手机验证码。
     */
    public boolean verifyChangePhoneCode(String mobile, String code) {
        CaptchaMessage latest = captchaMapper.findLatest(mobile, SCENE_PHONE_CHANGE);
        if (latest == null) {
            throw new BizException(ErrorCode.PARAM_INVALID, "验证码不存在");
        }
        if (latest.getExpireAt().isBefore(LocalDateTime.now())) {
            throw new BizException(ErrorCode.PARAM_INVALID, "验证码已过期");
        }
        return latest.getCode().equals(code);
    }

    private void saveCode(String mobile, String scene) {
        CaptchaMessage message = new CaptchaMessage();
        message.setMobile(mobile);
        message.setScene(scene);
        message.setCode(tokenKit.nextSmsCode());
        message.setExpireAt(LocalDateTime.now().plusMinutes(EXPIRE_MINUTES));
        captchaMapper.insert(message);
        log.info("sms code dispatched, mobile={}, scene={}", mobile, scene);
    }
}
