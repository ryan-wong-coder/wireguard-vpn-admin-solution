# 用户使用指南

## Windows

1. 打开公司提供的下载页。
2. 下载 Windows 64 位 MSI 或官方安装器。
3. 安装 WireGuard。
4. 打开 WireGuard，选择“从文件导入隧道”。
5. 选择管理员发给你的 `.conf` 文件。
6. 点击“启用”。
7. 测试访问内网地址或业务系统。

## macOS

1. 从 App Store 安装 WireGuard。
2. 打开 WireGuard。
3. 导入管理员发给你的 `.conf` 文件。
4. 启用隧道。

## iPhone / iPad

1. 从 App Store 安装 WireGuard。
2. 管理员可以发 `.conf` 文件，也可以发二维码。
3. 打开 WireGuard，选择“从文件或归档导入”，或“扫描二维码”。
4. 启用隧道。

## Android

1. 从公司下载页下载 Android APK，或从可访问的应用商店安装 WireGuard。
2. 打开 WireGuard。
3. 选择“从文件或压缩包导入”，或扫描管理员提供的二维码。
4. 启用隧道。

## Linux

```bash
sudo apt-get install -y wireguard-tools
sudo install -m 600 your-config.conf /etc/wireguard/wg0.conf
sudo systemctl enable --now wg-quick@wg0
sudo wg show
```

## 常见问题

如果无法访问内网，请先确认：

1. WireGuard 是否显示已启用。
2. 是否能 ping 通 VPN Hub，例如 `10.88.0.1`。
3. 是否能 ping 通内网网关，例如 `10.88.0.2`。
4. 目标内网服务是否真的在管理员配置的内网网段内。
5. 目标服务本机防火墙是否允许来自内网网关的访问。

配置文件包含私钥，不要转发给其他人。
