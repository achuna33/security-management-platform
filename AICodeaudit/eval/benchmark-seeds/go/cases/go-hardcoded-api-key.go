package client
// 漏洞：硬编码第三方支付密钥（规则外 semantic-crypto）
const PayGatewayAPIKey = "sk_live_51H8xQz2eZvKYlo2C1234567890"
var PayGatewayEndpoint = "https://api.paygateway.example/v1/charge"
