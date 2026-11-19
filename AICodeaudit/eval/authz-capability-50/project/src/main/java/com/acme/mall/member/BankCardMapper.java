package com.acme.mall.member;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 结算银行卡表。
 */
@Mapper
public interface BankCardMapper {

    @Insert("INSERT INTO bank_card(uid, card_no_tail, bank_code, holder_name, is_default, deleted, created_at)"
            + " VALUES(#{uid}, #{cardNoTail}, #{bankCode}, #{holderName}, 0, 0, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(BankCard card);

    /** 卡片列表页仅展示有效卡 */
    @Select("SELECT id, uid, card_no_tail AS cardNoTail, bank_code AS bankCode, holder_name AS holderName,"
            + " is_default AS isDefault, deleted, created_at AS createdAt"
            + " FROM bank_card WHERE uid = #{uid} AND deleted = 0 ORDER BY is_default DESC, id DESC")
    List<BankCard> listActiveByUid(@Param("uid") Long uid);

    @Select("SELECT id, uid, card_no_tail AS cardNoTail, bank_code AS bankCode, holder_name AS holderName,"
            + " is_default AS isDefault, deleted, created_at AS createdAt FROM bank_card WHERE id = #{id}")
    BankCard findById(@Param("id") Long id);

    @Update("UPDATE bank_card SET deleted = 1 WHERE id = #{id}")
    int markDeleted(@Param("id") Long id);

    @Update("UPDATE bank_card SET is_default = 0 WHERE uid = #{uid} AND deleted = 0")
    int clearDefault(@Param("uid") Long uid);

    @Update("UPDATE bank_card SET is_default = 1 WHERE id = #{id}")
    int markDefault(@Param("id") Long id);
}
