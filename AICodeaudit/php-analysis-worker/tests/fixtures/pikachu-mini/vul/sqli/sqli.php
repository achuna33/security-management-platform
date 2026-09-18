<?php
// pikachu-like file-scope SQLi fixture for CLI zip/phar gate tests
$id = $_GET['id'] ?? '1';
$sql = 'SELECT * FROM t WHERE id = ' . $id;
mysqli_query($link, $sql);
