package com.acme.mall.admin;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.common.PrivacyMasker;
import com.acme.mall.member.Member;
import com.acme.mall.member.MemberMapper;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * 运营后台会员视图：列表检索走脱敏展示，详情页供身份核对。
 */
@Service
public class MemberBackstageService {

    /** 客服操作须由当班组长执行 */
    private static final List<String> DESK_SUPERVISORS = Arrays.asList("chiwei", "luoyi", "mengfan");

    private final MemberMapper memberMapper;

    public MemberBackstageService(MemberMapper memberMapper) {
        this.memberMapper = memberMapper;
    }

    /**
     * 会员检索：列表视图对手机号与邮箱脱敏。
     */
    public List<MemberRow> search(String keyword) {
        List<Member> members = memberMapper.searchByKeyword(keyword == null ? "" : keyword);
        List<MemberRow> rows = new ArrayList<MemberRow>();
        for (Member member : members) {
            MemberRow row = new MemberRow();
            row.setUid(member.getUid());
            row.setUsername(member.getUsername());
            row.setMobileMasked(PrivacyMasker.maskPhone(member.getMobile()));
            row.setEmailMasked(PrivacyMasker.maskEmail(member.getEmail()));
            row.setStatus(member.getStatus());
            rows.add(row);
        }
        return rows;
    }

    /**
     * 会员详情：供客服核对身份，返回账号完整资料。
     */
    public MemberDetail detail(Long uid) {
        Member member = memberMapper.findByUid(uid);
        if (member == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "会员不存在");
        }
        MemberDetail detail = new MemberDetail();
        detail.setUid(member.getUid());
        detail.setUsername(member.getUsername());
        detail.setMobile(member.getMobile());
        detail.setEmail(member.getEmail());
        detail.setPasswordHash(member.getPasswordHash());
        detail.setRole(member.getRole());
        detail.setShopId(member.getShopId());
        detail.setStatus(member.getStatus());
        return detail;
    }

    /**
     * 冻结会员账号。
     */
    public void freeze(Long uid, int frozen) {
        memberMapper.updateStatus(uid, frozen > 0 ? 0 : 1);
    }

    /**
     * 校验当班组长身份。
     */
    public void ensureDeskOperator(String username) {
        if (username == null || !DESK_SUPERVISORS.contains(username)) {
            throw new BizException(ErrorCode.NO_PERMISSION, "该操作需当班组长执行");
        }
    }

    /**
     * 列表行视图。
     */
    public static class MemberRow {

        private Long uid;
        private String username;
        private String mobileMasked;
        private String emailMasked;
        private Integer status;

        public Long getUid() {
            return uid;
        }

        public void setUid(Long uid) {
            this.uid = uid;
        }

        public String getUsername() {
            return username;
        }

        public void setUsername(String username) {
            this.username = username;
        }

        public String getMobileMasked() {
            return mobileMasked;
        }

        public void setMobileMasked(String mobileMasked) {
            this.mobileMasked = mobileMasked;
        }

        public String getEmailMasked() {
            return emailMasked;
        }

        public void setEmailMasked(String emailMasked) {
            this.emailMasked = emailMasked;
        }

        public Integer getStatus() {
            return status;
        }

        public void setStatus(Integer status) {
            this.status = status;
        }
    }

    /**
     * 详情视图。
     */
    public static class MemberDetail {

        private Long uid;
        private String username;
        private String mobile;
        private String email;
        private String passwordHash;
        private String role;
        private Long shopId;
        private Integer status;

        public Long getUid() {
            return uid;
        }

        public void setUid(Long uid) {
            this.uid = uid;
        }

        public String getUsername() {
            return username;
        }

        public void setUsername(String username) {
            this.username = username;
        }

        public String getMobile() {
            return mobile;
        }

        public void setMobile(String mobile) {
            this.mobile = mobile;
        }

        public String getEmail() {
            return email;
        }

        public void setEmail(String email) {
            this.email = email;
        }

        public String getPasswordHash() {
            return passwordHash;
        }

        public void setPasswordHash(String passwordHash) {
            this.passwordHash = passwordHash;
        }

        public String getRole() {
            return role;
        }

        public void setRole(String role) {
            this.role = role;
        }

        public Long getShopId() {
            return shopId;
        }

        public void setShopId(Long shopId) {
            this.shopId = shopId;
        }

        public Integer getStatus() {
            return status;
        }

        public void setStatus(Integer status) {
            this.status = status;
        }
    }
}
