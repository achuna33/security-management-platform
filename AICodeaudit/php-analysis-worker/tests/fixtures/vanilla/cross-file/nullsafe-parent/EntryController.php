<?php
namespace App\Controller;

class EntryController extends \App\Controller\BaseController
{
    public function store()
    {
        // $this?-> 形态：to 必须归一为 '$this->runQuery'（不带 ?，ADR-1），
        // 否则 SymbolIndexer 的 $this-> 解析正则失配。
        $this?->runQuery($_GET['q']);
    }
}
