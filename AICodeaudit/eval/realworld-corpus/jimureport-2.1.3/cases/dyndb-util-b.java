/*
 * Decompiled with CFR 0.152.
 */
package org.jeecg.modules.jmreport.dyndb.util;

import org.jeecg.modules.jmreport.common.util.OkConvertUtils;

public class b {
    public static final String a = "show table status";
    public static final String b = "select relname as name,cast(obj_description(relfilenode,'pg_class') as varchar) as comments from pg_class c  where  relkind = 'r' and relname not like 'pg_%' and relname not like 'sql_%' order by relname";
    public static final String c = "select table_name name,comments comments from user_tab_comments";
    public static final String d = "SELECT DISTINCT CAST(d.name AS varchar(500)) name,CAST(f.value AS varchar(500)) comments FROM syscolumns a\nLEFT JOIN systypes b ON a.xusertype= b.xusertype\nINNER JOIN sysobjects d ON a.id= d.id\nAND d.xtype= 'U'\nAND d.name<> 'dtproperties'\nLEFT JOIN syscomments e ON a.cdefault= e.id\nLEFT JOIN sys.extended_properties g ON a.id= g.major_id\nAND a.colid= g.minor_id\nLEFT JOIN sys.extended_properties f ON d.id= f.major_id\nAND f.minor_id= 0 ;";
    public static final String e = "SELECT DISTINCT TABLE_NAME name,REMARKS comments FROM V_SYS_TABLES WHERE TABLE_SCHEM NOT IN('INFO_SCHEM','PUBLIC','STAGENT')";
    public static final String f = "SELECT DISTINCT tablename name,tablename comments FROM SYS_TABLES WHERE schemaname NOT IN('SYS_CATALOG','information_schema','SYSLOGICAL','pg_catalog','sysmac','sys')";
    public static final String g = "SELECT TABLE_NAME name,TABLE_NAME comments FROM INFORMATION_SCHEMA.SYSTEM_TABLES WHERE TABLE_SCHEM NOT IN ('SYSTEM_LOBS','INFORMATION_SCHEMA')";
    public static final String h = "SELECT NAME name,REMARKS comments FROM SYSIBM.SYSTABLES WHERE TYPE='T' AND CREATOR NOT IN('SYSIBM','SYSTOOLS')";
    public static final String i = "SELECT TABLE_NAME name,REMARKS comments FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA !='INFORMATION_SCHEMA';";
    public static final String j = "SELECT  distinct  name as name,name as comments FROM sqlite_master where type='table' order by name";
    public static final String k = "select distinct  t.tablename as name,t.tablename as comments \nfrom sys.systables t, sys.sysschemas s\nwhere t.schemaid = s.schemaid\n  and t.tabletype = 'T'\norder by t.tablename";
    private static final String l = "select column_name,data_type,column_comment,numeric_precision,numeric_scale,character_maximum_length,is_nullable nullable from information_schema.columns where table_name = :tableName and table_schema = :schema order by ORDINAL_POSITION";
    private static final String m = "select colstable.column_name column_name, colstable.data_type data_type, commentstable.comments column_comment, colstable.Data_Precision column_precision, colstable.Data_Scale column_scale,colstable.Char_Length,colstable.nullable from user_tab_cols colstable  inner join user_col_comments commentstable  on colstable.column_name = commentstable.column_name  where colstable.table_name = commentstable.table_name  and colstable.table_name = :tableName";
    private static final String n = "select icm.column_name as column_name,icm.udt_name as data_type,fieldtxt.descript as column_comment, icm.numeric_precision_radix as numeric_precision ,icm.numeric_scale as numeric_scale ,icm.character_maximum_length as character_maximum_length,icm.is_nullable as nullable  from information_schema.columns icm, (SELECT A.attnum,( SELECT description FROM pg_catalog.pg_description WHERE objoid = A.attrelid AND objsubid = A.attnum ) AS descript,A.attname \tFROM pg_catalog.pg_attribute A WHERE A.attrelid = ( SELECT oid FROM pg_class WHERE relname = :tableName ) AND A.attnum > 0 AND NOT A.attisdropped  ORDER BY\tA.attnum ) fieldtxt where icm.table_name=:tableName and fieldtxt.attname = icm.column_name";
    private static final String o = "select distinct cast(a.name as varchar(50)) column_name,  cast(b.name as varchar(50)) data_type,  cast(e.value as NVARCHAR(200)) comment,  cast(ColumnProperty(a.object_id,a.Name,'Precision') as int) num_precision,  cast(ColumnProperty(a.object_id,a.Name,'Scale') as int) num_scale,  a.max_length,  (case when a.is_nullable=1 then 'y' else 'n' end) nullable,column_id   from sys.columns a left join sys.types b on a.user_type_id=b.user_type_id left join (select top 1 * from sys.objects where type = 'U' and name =:tableName  order by name) c on a.object_id=c.object_id left join sys.extended_properties e on e.major_id=c.object_id and e.minor_id=a.column_id and e.class=1 where c.name=:tableName order by a.column_id";
    private static final String p = "SHOW TABLES";

    public static boolean a(String dbUrl) {
        return org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "mysql") || org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "mariadb") || org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "polardb");
    }

    public static boolean b(String dbType) {
        return org.jeecg.modules.jmreport.dyndb.util.b.a(dbType, "oracle9i") || org.jeecg.modules.jmreport.dyndb.util.b.a(dbType, "oracle") || org.jeecg.modules.jmreport.dyndb.util.b.a(dbType, "dm") || org.jeecg.modules.jmreport.dyndb.util.b.a(dbType, "edb");
    }

    public static boolean c(String dbType) {
        return org.jeecg.modules.jmreport.dyndb.util.b.a(dbType, "sqlserver") || org.jeecg.modules.jmreport.dyndb.util.b.a(dbType, "sqlserver2012");
    }

    public static boolean d(String dbType) {
        return org.jeecg.modules.jmreport.dyndb.util.b.a(dbType, "postgresql") || org.jeecg.modules.jmreport.dyndb.util.b.a(dbType, "zenith");
    }

    public static boolean a(String dbUrl, String dbType) {
        return dbUrl.toLowerCase().contains(dbType);
    }

    public static String e(String sql) {
        return String.format("SELECT COUNT(1) total FROM ( %s ) temp_count", sql);
    }

    private static int i(String sql) {
        int selectIndex = sql.toLowerCase().indexOf("select");
        int selectDistinctIndex = sql.toLowerCase().indexOf("select distinct");
        return selectIndex + (selectDistinctIndex == selectIndex ? 15 : 6);
    }

    public static String f(String dbUrl) {
        if (OkConvertUtils.isNotEmpty(dbUrl)) {
            if (org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl)) {
                return a;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.b(dbUrl)) {
                return c;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.d(dbUrl)) {
                return b;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.c(dbUrl)) {
                return d;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "oscar")) {
                return e;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "kingbase")) {
                return f;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "hsqldb")) {
                return g;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "db2")) {
                return h;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "h2")) {
                return i;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "sqlite")) {
                return j;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "derby")) {
                return k;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "clickhouse") || org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "taos")) {
                return p;
            }
        }
        return null;
    }

    public static String g(String dbUrl) {
        if (OkConvertUtils.isNotEmpty(dbUrl)) {
            if (org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl)) {
                return l;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.b(dbUrl)) {
                return m;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.d(dbUrl) || org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "oscar") || org.jeecg.modules.jmreport.dyndb.util.b.a(dbUrl, "kingbase")) {
                return n;
            }
            if (org.jeecg.modules.jmreport.dyndb.util.b.c(dbUrl)) {
                return o;
            }
        }
        return null;
    }

    public static String[] getAllSql() {
        return new String[]{a, c, b, d, e, f, g, h, i, j, k, l, m, n, o};
    }

    public static String h(String url) {
        if (org.jeecg.modules.jmreport.dyndb.util.b.a((String)url, "mysql")) {
            url = ((String)url).indexOf("allowLoadLocalInfile") > 0 ? ((String)url).replaceAll("(?i)allowLoadLocalInfile=true", "allowLoadLocalInfile=false") : (String)url + "&allowLoadLocalInfile=false";
        }
        return url;
    }
}
