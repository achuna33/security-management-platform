<?php
function run_query($id)
{
    mysqli_query($db, 'SELECT * FROM t WHERE id=' . $id);
}

$fn = 'run_query';
$fn($_GET['id']);
