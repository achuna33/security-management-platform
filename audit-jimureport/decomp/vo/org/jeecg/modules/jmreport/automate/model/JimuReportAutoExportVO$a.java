/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  lombok.Generated
 */
package org.jeecg.modules.jmreport.automate.model;

import java.util.Map;
import lombok.Generated;

public static class JimuReportAutoExportVO.a {
    String a;
    Map<String, String> b;
    String c;
    String d;

    @Generated
    public JimuReportAutoExportVO.a() {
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
        if (!(o instanceof JimuReportAutoExportVO.a)) {
            return false;
        }
        JimuReportAutoExportVO.a other = (JimuReportAutoExportVO.a)o;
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
        return other instanceof JimuReportAutoExportVO.a;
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
