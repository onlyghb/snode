# snode

sing-box 多节点管理脚本：一个服务承载多个节点，每个节点独立出站（直连 / 全量中转 / 规则分流）。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/onlyghb/snode/main/node.sh)
```

## 协议

| 协议 | 说明 |
|---|---|
| VLESS + Reality + Vision | 免域名；默认端口 33441；SNI 优先选同机房 / 同 ASN 站点 |
| AnyTLS | 需域名，ACME 自动证书 |
| Shadowsocks | 2022-blake3 系列，适合服务器间中转 |
| SOCKS5 | 无加密，仅限可信链路 |

## 子命令

```
install   安装 / 初始化         add       新增节点
list      节点列表              show      分享链接 / 二维码
outbound  修改节点出站          upstream  上游出口管理
rules     分流总览              rebuild   重新生成配置并重启
bbr       BBR + fq (on/off/status)
update    升级 sing-box         uninstall 卸载
```

## 默认安全设置

- 经代理访问本机 / 内网 / 云元数据、25 端口、BT 一律拒绝
- 日志只记 `warn` 及以上，配置与日志仅 root 可读
- systemd 沙箱运行，最小权限

## 文件

```
/etc/sing-box/config.json   生成的配置 (勿手改)
/etc/sing-box/nodes.json    节点数据
/etc/sing-box/links/        分享链接与客户端配置
```

要求 systemd Linux（Debian / Ubuntu / RHEL 系），sing-box ≥ 1.14 会自动安装。
