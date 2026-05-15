# Security Policy

## 不要提交的内容

以下文件包含密钥、密码或可直接接入 VPN 的凭据，必须留在服务器或安全的内部介质中：

- `clients/*.conf`
- `qr/*.png`
- `auth.json`
- `clients.json`
- 真实的 `/etc/wireguard/wg0.conf`
- `ADMIN_CREDENTIALS.txt`
- `web/downloads/` 中的二进制安装包

## 管理后台暴露策略

管理后台建议只允许 VPN 网段访问。未配置 HTTPS 前，不要把 `/admin/` 暴露到公网。

## 密钥轮换

- 员工离职或设备丢失时，应在后台吊销对应 peer。
- 如果服务端私钥疑似泄露，应重建服务端密钥、重发所有客户端配置。
- 管理员密码建议定期更换，至少 12 位，并使用密码管理器保存。
