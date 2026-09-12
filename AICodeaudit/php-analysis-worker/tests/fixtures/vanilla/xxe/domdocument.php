<?php
// P1 XXE：DOMDocument 实例形态 loadXML 解析用户可控 XML
$xml = $_POST['xml'] ?? '';
$doc = new DOMDocument();
$doc->loadXML($xml);
