package com.acme.mall.auth;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

/**
 * 口令重置凭证表。
 */
@Mapper
public interface PasswordResetMapper {

    @Insert("INSERT INTO password_reset_token(account, token, expire_at, created_at)"
            + " VALUES(#{account}, #{token}, #{expireAt}, NOW())")
    int insert(PasswordResetToken resetToken);

    @Select("SELECT id, account, token, expire_at AS expireAt, created_at AS createdAt"
            + " FROM password_reset_token WHERE token = #{token} ORDER BY id DESC LIMIT 1")
    PasswordResetToken findByToken(@Param("token") String token);
}
