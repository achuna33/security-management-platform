<?php
// @ 抑制符不应使 Sink 逃逸：@include 用户可控路径
$page = $_GET['page'] ?? 'home';
@include __DIR__ . '/pages/' . $page;
