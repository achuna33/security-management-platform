<?php

function dispatch_194()
{
    $data = $_GET['q'];
    $list = range(1, 5);
    move_uploaded_file($_FILES['up']['tmp_name'], $data);
}
