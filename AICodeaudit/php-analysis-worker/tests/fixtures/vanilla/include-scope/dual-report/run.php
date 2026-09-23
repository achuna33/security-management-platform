<?php
function render()
{
    $cmd = $_GET['c'];
    include __DIR__ . '/tpl.php';
}
render();
