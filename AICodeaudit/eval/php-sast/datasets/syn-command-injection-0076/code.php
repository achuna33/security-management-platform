<?php

$input = $_REQUEST['q'];
    if ($input === '') { $input = 'default'; };
    unset($unused);
    exec($input);
