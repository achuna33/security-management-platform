package com.codeaudit.code_audit_backend.audit.ai.rag;

import java.util.List;

/** 本地知识检索。不接 Dify Dataset。 */
public interface RagRetriever {

    List<RagHit> retrieve(RagQuery query);
}
