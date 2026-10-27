package org.jeecg.modules.jmreport.dyndb.util;

    public static String i(String url) {
        if (url == null) {
            return null;
        }
        org.jeecg.modules.jmreport.dyndb.util.b.j(url);
        if (org.jeecg.modules.jmreport.dyndb.util.b.a(url)) {
            return org.jeecg.modules.jmreport.dyndb.util.b.k(url);
        }
        if (org.jeecg.modules.jmreport.dyndb.util.b.b(url, "db2")) {
            return org.jeecg.modules.jmreport.dyndb.util.b.l(url);
        }
        if (org.jeecg.modules.jmreport.dyndb.util.b.d(url)) {
            return org.jeecg.modules.jmreport.dyndb.util.b.m(url);
        }
        return url;
    }
    public static void j(String url) {
        String[] dangerousKeywords;
        if (url == null || url.isEmpty()) {
            return;
        }
        String lowerUrl = org.jeecg.modules.jmreport.dyndb.util.b.q(url);
        for (String keyword : dangerousKeywords = new String[]{"init=", "runscript", "socketfactory", "socketfactoryarg", "sslfactory", "sslfactoryarg", "loggerlevel", "loggerfile", "allowloadlocalinfile=true", "allowurlinlocalinfile=true", "propertiestransform", "connectionlifecycleinterceptors", "autodeserialize", "detectcustomcollations", "queryinterceptors", "statementinterceptors", "clientrerouteserverlistjndiname", "jndi:", "ldap:", "rmi:", "groovy:", "javascript:", "script:", "classloader", "loadclass"}) {
            if (!lowerUrl.contains(keyword)) continue;
            throw new IllegalArgumentException(String.format("\u5b89\u5168\u98ce\u9669\uff1aJDBC URL \u5305\u542b\u5371\u9669\u53c2\u6570\u6216\u534f\u8bae [%s]", keyword));
        }
    }

    private static String q(String url) {
        String normalized = url;
        try {
            normalized = URLDecoder.decode(url, "UTF-8");
        }
        catch (Exception e) {
            m.debug("JDBC URL \u89e3\u7801\u5931\u8d25\uff0c\u6309\u539f\u59cb\u4e32\u8fdb\u884c\u5b89\u5168\u68c0\u67e5\uff1a{}", (Object)e.getMessage());
