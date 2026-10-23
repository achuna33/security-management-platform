<?php
// 漏洞：硬编码支付回调签名密钥（规则外 semantic-crypto）
class PayConfig {
    const CALLBACK_SIGN_KEY = '9f8e7d6c5b4a3210fedcba9876543210';
}
