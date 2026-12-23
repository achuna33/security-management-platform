<?php
// M-defect6：业务调用 vendor 符号——vendor 文件按需解析进符号索引（vendor=true），
// 调用边解析到 vendor 定义；vendor 文件自身永不产出 finding。
namespace App;

use Acme\Greeter;
use Acme\BaseGateway;
use Acme\Legacy;
use function Acme\vendor_helper;

class Service extends BaseGateway
{
    public function run(): void
    {
        $greeter = new Greeter();
        $greeter->greet($_GET['id']);
        vendor_helper($_POST['opt']);
        Legacy::load($_REQUEST['k']);
    }
}
