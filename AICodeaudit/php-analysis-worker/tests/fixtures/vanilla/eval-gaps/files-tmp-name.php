<?php
// 评测集暴露缺口③：$_FILES[...]['tmp_name'] 是服务端临时路径（安全）；
// ['name'] 仍是攻击者可控文件名（污点）
move_uploaded_file($_FILES['f']['tmp_name'], '/var/www/static/a.jpg');
move_uploaded_file($_FILES['f']['tmp_name'], '/var/www/static/' . $_FILES['f']['name']);
