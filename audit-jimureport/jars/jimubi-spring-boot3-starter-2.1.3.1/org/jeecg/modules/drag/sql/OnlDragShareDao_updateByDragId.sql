UPDATE onl_drag_share
    SET
       preview_url = :onlDragShare.previewUrl,
       preview_lock = :onlDragShare.previewLock,
    <#if onlDragShare.lastUpdateTime ?exists>
       last_update_time = :onlDragShare.lastUpdateTime,
    </#if>
       term_of_validity = :onlDragShare.termOfValidity,
       status = :onlDragShare.status,
       preview_lock_status = :onlDragShare.previewLockStatus,
       share_token = :onlDragShare.shareToken
WHERE drag_id = :onlDragShare.dragId