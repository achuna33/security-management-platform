<?php
// 9-hop taint chain: default cap 8 must miss hop9; requested 12 with sink candidates must hit.
function hop1($x) { hop2($x); }
function hop2($x) { hop3($x); }
function hop3($x) { hop4($x); }
function hop4($x) { hop5($x); }
function hop5($x) { hop6($x); }
function hop6($x) { hop7($x); }
function hop7($x) { hop8($x); }
function hop8($x) { hop9($x); }
function hop9($x) { mysqli_query($db, 'SELECT ' . $x); }

hop1($_GET['id']);
