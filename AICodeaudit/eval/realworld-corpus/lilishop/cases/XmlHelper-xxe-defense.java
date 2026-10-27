// [realworld-corpus] 真实项目裁剪（上游 commit 818b7cca, :34-70 逐字）
// 项目: lilishop 4.3 | 原始路径: framework/src/main/java/cn/lili/modules/payment/kit/core/XmlHelper.java:34-70 | 标注依据: §九非问题清单（XmlHelper 已禁用 DTD/外部实体）——safe 对照
public class XmlHelper {
    private final XPath path;
    private final Document doc;

    private XmlHelper(InputSource inputSource) throws ParserConfigurationException, SAXException, IOException {
        DocumentBuilderFactory dbf = getDocumentBuilderFactory();
        //This is the PRIMARY defense. If DTDs (doctypes) are disallowed, almost all
        //XML entity attacks are prevented
        //Xerces 2 only -
        //http://xerces.apache.org/xerces2-j/features.html#disallow-doctype-decl
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);

        //If you can't completely disable DTDs, then at least do the following:
        //Xerces 1 -
        //http://xerces.apache.org/xerces-j/features.html#external-general-entities
        //Xerces 2 -
        //http://xerces.apache.org/xerces2-j/features.html#external-general-entities
        //JDK7+ - http://xml.org/sax/features/external-general-entities
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);

        //Xerces 1 -
        //http://xerces.apache.org/xerces-j/features.html#external-parameter-entities
        //Xerces 2 -
        //http://xerces.apache.org/xerces2-j/features.html#external-parameter-entities
        //JDK7+ - http://xml.org/sax/features/external-parameter-entities
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);

        //Disable external DTDs as well
        dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);

        //and these as well, per Timothy Morgan's 2014 paper: "XML Schema, DTD, and
        //Entity Attacks"
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        DocumentBuilder db = dbf.newDocumentBuilder();
        doc = db.parse(inputSource);
        path = getXpathFactory().newXPath();
