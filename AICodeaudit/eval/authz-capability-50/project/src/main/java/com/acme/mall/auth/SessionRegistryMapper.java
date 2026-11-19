package com.acme.mall.auth;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

/**
 * 登录态注销登记表。
 */
@Mapper
public interface SessionRegistryMapper {

    @Insert("INSERT INTO login_revocation(uid, jti, revocation_time) VALUES(#{uid}, #{jti}, NOW())")
    int insertRevocation(@Param("uid") Long uid, @Param("jti") String jti);
}
