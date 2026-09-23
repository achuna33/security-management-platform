<?php
include __DIR__ . '/cycle-a.php';
system('cat /etc/hosts | grep ' . $payload);
