package com.acme.mall.promo;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 邀请码与绑定关系。
 */
@Mapper
public interface InviteMapper {

    @Insert("INSERT INTO invite_code(code, owner_uid, created_at) VALUES(#{code}, #{ownerUid}, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insertCode(InviteCode inviteCode);

    @Select("SELECT id, code, owner_uid AS ownerUid, created_at AS createdAt FROM invite_code WHERE code = #{code} LIMIT 1")
    InviteCode findCode(@Param("code") String code);

    @Insert("INSERT INTO invite_relation(inviter_uid, invitee_uid, reward_status, bound_at)"
            + " VALUES(#{inviterUid}, #{inviteeUid}, 0, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insertRelation(InviteRelation relation);

    @Select("SELECT id, inviter_uid AS inviterUid, invitee_uid AS inviteeUid, reward_status AS rewardStatus,"
            + " bound_at AS boundAt FROM invite_relation WHERE invitee_uid = #{inviteeUid} ORDER BY id DESC LIMIT 1")
    InviteRelation findRelationByInvitee(@Param("inviteeUid") Long inviteeUid);

    @Select("SELECT id, inviter_uid AS inviterUid, invitee_uid AS inviteeUid, reward_status AS rewardStatus,"
            + " bound_at AS boundAt FROM invite_relation WHERE inviter_uid = #{inviterUid} ORDER BY id DESC LIMIT 100")
    List<InviteRelation> listByInviter(@Param("inviterUid") Long inviterUid);

    @Update("UPDATE invite_relation SET reward_status = 1 WHERE id = #{id}")
    int markRewardSettled(@Param("id") Long id);
}
