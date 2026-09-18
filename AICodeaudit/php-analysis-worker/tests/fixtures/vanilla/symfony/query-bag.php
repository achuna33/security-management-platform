<?php
// Symfony request bag（§6.5 一期 Source 表）：$request->query->get('q')
$q = $request->query->get('q');
echo "结果: " . $q;
