# mypanel 1.0.0 安装方法

适用于使用 systemd 的 Debian 和 Ubuntu，支持 AMD64、ARM64。以 root 或具有 sudo 权限的账号登录服务器。

## 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/cnet999/mypanel/v1.0.0/deploy.sh | bash
```

如果服务器没有 curl，请先以 root 执行 `apt-get update && apt-get install -y ca-certificates curl`。

1. 保存终端打印的初始管理员口令。
2. 选择面板入口。使用同机 Lucky 反代时选 **1**，端口默认 `7891`，反代域名留空。Lucky 后端填 `http://127.0.0.1:7891`，开启「使用目标地址 Host 请求头」。
3. 通过安装脚本显示的地址登录，在「核心管理」中获取版本并安装核心。

选择 **2** 可用 IP 直连，仅适合可信隔离网络，HTTP 会明文传输口令。选择 **3** 使用 HTTPS 直连，需准备与管理域名或 IP 匹配、面板账号可读取的 PEM 证书链和私钥。

安装后运行 `sudo navie status` 查看地址和版本，运行 `sudo navie access` 重新选择入口。已有安装请先备份，再运行上方命令，选 **0** 保留原入口。
