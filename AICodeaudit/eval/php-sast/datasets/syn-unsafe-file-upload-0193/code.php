<?php

function process_193()
{
    $value = $_COOKIE['q'];
    $list = range(1, 5);
    move_uploaded_file($_FILES['up']['tmp_name'], $value);
}
