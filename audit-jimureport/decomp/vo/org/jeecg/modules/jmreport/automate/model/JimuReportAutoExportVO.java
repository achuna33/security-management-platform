/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  com.alibaba.fastjson.JSONArray
 *  com.alibaba.fastjson.JSONObject
 *  lombok.Generated
 */
package org.jeecg.modules.jmreport.automate.model;

import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import lombok.Generated;
import org.jeecg.modules.jmreport.common.util.OkConvertUtils;

public class JimuReportAutoExportVO
implements Serializable {
    private static final long serialVersionUID = -8862850351955821972L;
    String exportLogId;
    @Deprecated
    String exportType;
    @Deprecated
    List<String> reportIds;
    List<a> reportParams;
    String receiverEmail;
    private String exportFrom;
    private String fromId;
    private String fromName;
    String batchNo;
    String domain;
    String token;
    String fileSyncPath;
    String fileSyncedPath;

    @Deprecated
    public List<Map<String, Object>> getReportParams4Py() {
        if (OkConvertUtils.isEmpty(this.reportParams)) {
            return new ArrayList<Map<String, Object>>();
        }
        List<Map<String, Object>> result = this.reportParams.stream().map(detail -> {
            HashMap<String, Object> data = new HashMap<String, Object>();
            data.put("id", detail.getId());
            data.put("params", detail.getParams());
            data.put("export_type", detail.getExportType());
            return data;
        }).collect(Collectors.toList());
        return result;
    }

    public JSONArray getReportParams4ExportMore() {
        JSONArray result = new JSONArray();
        if (OkConvertUtils.isEmpty(this.reportParams)) {
            return result;
        }
        for (a detail : this.reportParams) {
            JSONObject data = new JSONObject();
            data.put("reportId", (Object)detail.getId());
            data.put("queryParam", (Object)JSONObject.toJSONString(detail.getParams()));
            data.put("exportType", (Object)detail.getExportType());
            data.put("fileName", (Object)detail.getFileName());
            result.add((Object)data);
        }
        return result;
    }

    @Generated
    public JimuReportAutoExportVO() {
    }

    @Generated
    public String getExportLogId() {
        return this.exportLogId;
    }

    @Deprecated
    @Generated
    public String getExportType() {
        return this.exportType;
    }

    @Deprecated
    @Generated
    public List<String> getReportIds() {
        return this.reportIds;
    }

    @Generated
    public List<a> getReportParams() {
        return this.reportParams;
    }

    @Generated
    public String getReceiverEmail() {
        return this.receiverEmail;
    }

    @Generated
    public String getExportFrom() {
        return this.exportFrom;
    }

    @Generated
    public String getFromId() {
        return this.fromId;
    }

    @Generated
    public String getFromName() {
        return this.fromName;
    }

    @Generated
    public String getBatchNo() {
        return this.batchNo;
    }

    @Generated
    public String getDomain() {
        return this.domain;
    }

    @Generated
    public String getToken() {
        return this.token;
    }

    @Generated
    public String getFileSyncPath() {
        return this.fileSyncPath;
    }

    @Generated
    public String getFileSyncedPath() {
        return this.fileSyncedPath;
    }

    @Generated
    public void setExportLogId(String exportLogId) {
        this.exportLogId = exportLogId;
    }

    @Deprecated
    @Generated
    public void setExportType(String exportType) {
        this.exportType = exportType;
    }

    @Deprecated
    @Generated
    public void setReportIds(List<String> reportIds) {
        this.reportIds = reportIds;
    }

    @Generated
    public void setReportParams(List<a> reportParams) {
        this.reportParams = reportParams;
    }

    @Generated
    public void setReceiverEmail(String receiverEmail) {
        this.receiverEmail = receiverEmail;
    }

    @Generated
    public void setExportFrom(String exportFrom) {
        this.exportFrom = exportFrom;
    }

    @Generated
    public void setFromId(String fromId) {
        this.fromId = fromId;
    }

    @Generated
    public void setFromName(String fromName) {
        this.fromName = fromName;
    }

    @Generated
    public void setBatchNo(String batchNo) {
        this.batchNo = batchNo;
    }

    @Generated
    public void setDomain(String domain) {
        this.domain = domain;
    }

    @Generated
    public void setToken(String token) {
        this.token = token;
    }

    @Generated
    public void setFileSyncPath(String fileSyncPath) {
        this.fileSyncPath = fileSyncPath;
    }

    @Generated
    public void setFileSyncedPath(String fileSyncedPath) {
        this.fileSyncedPath = fileSyncedPath;
    }

    @Generated
    public String toString() {
        return "JimuReportAutoExportVO(exportLogId=" + this.getExportLogId() + ", exportType=" + this.getExportType() + ", reportIds=" + this.getReportIds() + ", reportParams=" + this.getReportParams() + ", receiverEmail=" + this.getReceiverEmail() + ", exportFrom=" + this.getExportFrom() + ", fromId=" + this.getFromId() + ", fromName=" + this.getFromName() + ", batchNo=" + this.getBatchNo() + ", domain=" + this.getDomain() + ", token=" + this.getToken() + ", fileSyncPath=" + this.getFileSyncPath() + ", fileSyncedPath=" + this.getFileSyncedPath() + ")";
    }

    @Generated
    public boolean equals(Object o) {
        if (o == this) {
            return true;
        }
        if (!(o instanceof JimuReportAutoExportVO)) {
            return false;
        }
        JimuReportAutoExportVO other = (JimuReportAutoExportVO)o;
        if (!other.canEqual(this)) {
            return false;
        }
        String this$exportLogId = this.getExportLogId();
        String other$exportLogId = other.getExportLogId();
        if (this$exportLogId == null ? other$exportLogId != null : !this$exportLogId.equals(other$exportLogId)) {
            return false;
        }
        String this$exportType = this.getExportType();
        String other$exportType = other.getExportType();
        if (this$exportType == null ? other$exportType != null : !this$exportType.equals(other$exportType)) {
            return false;
        }
        List<String> this$reportIds = this.getReportIds();
        List<String> other$reportIds = other.getReportIds();
        if (this$reportIds == null ? other$reportIds != null : !((Object)this$reportIds).equals(other$reportIds)) {
            return false;
        }
        List<a> this$reportParams = this.getReportParams();
        List<a> other$reportParams = other.getReportParams();
        if (this$reportParams == null ? other$reportParams != null : !((Object)this$reportParams).equals(other$reportParams)) {
            return false;
        }
        String this$receiverEmail = this.getReceiverEmail();
        String other$receiverEmail = other.getReceiverEmail();
        if (this$receiverEmail == null ? other$receiverEmail != null : !this$receiverEmail.equals(other$receiverEmail)) {
            return false;
        }
        String this$exportFrom = this.getExportFrom();
        String other$exportFrom = other.getExportFrom();
        if (this$exportFrom == null ? other$exportFrom != null : !this$exportFrom.equals(other$exportFrom)) {
            return false;
        }
        String this$fromId = this.getFromId();
        String other$fromId = other.getFromId();
        if (this$fromId == null ? other$fromId != null : !this$fromId.equals(other$fromId)) {
            return false;
        }
        String this$fromName = this.getFromName();
        String other$fromName = other.getFromName();
        if (this$fromName == null ? other$fromName != null : !this$fromName.equals(other$fromName)) {
            return false;
        }
        String this$batchNo = this.getBatchNo();
        String other$batchNo = other.getBatchNo();
        if (this$batchNo == null ? other$batchNo != null : !this$batchNo.equals(other$batchNo)) {
            return false;
        }
        String this$domain = this.getDomain();
        String other$domain = other.getDomain();
        if (this$domain == null ? other$domain != null : !this$domain.equals(other$domain)) {
            return false;
        }
        String this$token = this.getToken();
        String other$token = other.getToken();
        if (this$token == null ? other$token != null : !this$token.equals(other$token)) {
            return false;
        }
        String this$fileSyncPath = this.getFileSyncPath();
        String other$fileSyncPath = other.getFileSyncPath();
        if (this$fileSyncPath == null ? other$fileSyncPath != null : !this$fileSyncPath.equals(other$fileSyncPath)) {
            return false;
        }
        String this$fileSyncedPath = this.getFileSyncedPath();
        String other$fileSyncedPath = other.getFileSyncedPath();
        return !(this$fileSyncedPath == null ? other$fileSyncedPath != null : !this$fileSyncedPath.equals(other$fileSyncedPath));
    }

    @Generated
    protected boolean canEqual(Object other) {
        return other instanceof JimuReportAutoExportVO;
    }

    @Generated
    public int hashCode() {
        int PRIME = 59;
        int result = 1;
        String $exportLogId = this.getExportLogId();
        result = result * 59 + ($exportLogId == null ? 43 : $exportLogId.hashCode());
        String $exportType = this.getExportType();
        result = result * 59 + ($exportType == null ? 43 : $exportType.hashCode());
        List<String> $reportIds = this.getReportIds();
        result = result * 59 + ($reportIds == null ? 43 : ((Object)$reportIds).hashCode());
        List<a> $reportParams = this.getReportParams();
        result = result * 59 + ($reportParams == null ? 43 : ((Object)$reportParams).hashCode());
        String $receiverEmail = this.getReceiverEmail();
        result = result * 59 + ($receiverEmail == null ? 43 : $receiverEmail.hashCode());
        String $exportFrom = this.getExportFrom();
        result = result * 59 + ($exportFrom == null ? 43 : $exportFrom.hashCode());
        String $fromId = this.getFromId();
        result = result * 59 + ($fromId == null ? 43 : $fromId.hashCode());
        String $fromName = this.getFromName();
        result = result * 59 + ($fromName == null ? 43 : $fromName.hashCode());
        String $batchNo = this.getBatchNo();
        result = result * 59 + ($batchNo == null ? 43 : $batchNo.hashCode());
        String $domain = this.getDomain();
        result = result * 59 + ($domain == null ? 43 : $domain.hashCode());
        String $token = this.getToken();
        result = result * 59 + ($token == null ? 43 : $token.hashCode());
        String $fileSyncPath = this.getFileSyncPath();
        result = result * 59 + ($fileSyncPath == null ? 43 : $fileSyncPath.hashCode());
        String $fileSyncedPath = this.getFileSyncedPath();
        result = result * 59 + ($fileSyncedPath == null ? 43 : $fileSyncedPath.hashCode());
        return result;
    }

    public static class a {
        String a;
        Map<String, String> b;
        String c;
        String d;

        @Generated
        public a() {
        }

        @Generated
        public String getId() {
            return this.a;
        }

        @Generated
        public Map<String, String> getParams() {
            return this.b;
        }

        @Generated
        public String getExportType() {
            return this.c;
        }

        @Generated
        public String getFileName() {
            return this.d;
        }

        @Generated
        public void setId(String id) {
            this.a = id;
        }

        @Generated
        public void setParams(Map<String, String> params) {
            this.b = params;
        }

        @Generated
        public void setExportType(String exportType) {
            this.c = exportType;
        }

        @Generated
        public void setFileName(String fileName) {
            this.d = fileName;
        }

        @Generated
        public boolean equals(Object o) {
            if (o == this) {
                return true;
            }
            if (!(o instanceof a)) {
                return false;
            }
            a other = (a)o;
            if (!other.a(this)) {
                return false;
            }
            String this$id = this.getId();
            String other$id = other.getId();
            if (this$id == null ? other$id != null : !this$id.equals(other$id)) {
                return false;
            }
            Map<String, String> this$params = this.getParams();
            Map<String, String> other$params = other.getParams();
            if (this$params == null ? other$params != null : !((Object)this$params).equals(other$params)) {
                return false;
            }
            String this$exportType = this.getExportType();
            String other$exportType = other.getExportType();
            if (this$exportType == null ? other$exportType != null : !this$exportType.equals(other$exportType)) {
                return false;
            }
            String this$fileName = this.getFileName();
            String other$fileName = other.getFileName();
            return !(this$fileName == null ? other$fileName != null : !this$fileName.equals(other$fileName));
        }

        @Generated
        protected boolean a(Object other) {
            return other instanceof a;
        }

        @Generated
        public int hashCode() {
            int PRIME = 59;
            int result = 1;
            String $id = this.getId();
            result = result * 59 + ($id == null ? 43 : $id.hashCode());
            Map<String, String> $params = this.getParams();
            result = result * 59 + ($params == null ? 43 : ((Object)$params).hashCode());
            String $exportType = this.getExportType();
            result = result * 59 + ($exportType == null ? 43 : $exportType.hashCode());
            String $fileName = this.getFileName();
            result = result * 59 + ($fileName == null ? 43 : $fileName.hashCode());
            return result;
        }

        @Generated
        public String toString() {
            return "JimuReportAutoExportVO.ExportReportDetail(id=" + this.getId() + ", params=" + this.getParams() + ", exportType=" + this.getExportType() + ", fileName=" + this.getFileName() + ")";
        }
    }
}
