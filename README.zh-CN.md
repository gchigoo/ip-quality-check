# ip-quality-check

[English](README.md)

一份独立的 Bash 脚本，检查**当前机器的公网 IPv4 出口**，用来回答：

- 公网 IP、ASN、前缀、组织、国家分别是什么？
- 多个独立来源有没有把它标成机房、代理、VPN、Tor 或其他风险？
- 是否命中常见 DNSBL，有没有 PTR？
- TCP/25 能不能完成一次安全的 SMTP 握手？
- Netflix、YouTube、ChatGPT、Gemini、Grok、Claude 是否接受这个出口的匿名访问？

脚本直接访问公开数据源和各服务官方入口，**不调用** `check.place`、IPQuality 聚合接口，也不使用任何第三方「解锁检测 API」。

## 一键执行（VPS）

需要 `bash`、`curl`、`jq`、`dig`。常见 Ubuntu/Debian VPS：

```bash
curl -fsSL https://raw.githubusercontent.com/gchigoo/ip-quality-check/main/ip-quality.sh | bash
```

只要 JSON（标准输出只有一份对象）：

```bash
curl -fsSL https://raw.githubusercontent.com/gchigoo/ip-quality-check/main/ip-quality.sh | bash -s -- --json
```

GitHub raw 较慢时可以用 jsDelivr：

```bash
curl -fsSL https://cdn.jsdelivr.net/gh/gchigoo/ip-quality-check@main/ip-quality.sh | bash
```

进程替换写法（脚本不占用标准输入，参数更直观）：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/gchigoo/ip-quality-check/main/ip-quality.sh) --no-color
```

把远程脚本交给 shell 之前请先自己读一遍。远端运行只创建临时目录，退出即删，不装软件、不落盘。

## 本机运行

```bash
git clone https://github.com/gchigoo/ip-quality-check.git
cd ip-quality-check
bash ip-quality.sh
bash ip-quality.sh --json
bash ip-quality.sh --no-color
bash ip-quality.sh --help
```

## 依赖

| 命令 | 是否必需 | 说明 |
|---|---|---|
| `bash` | 是 | 语法按 3.2+ 兼容 |
| `curl` | 是 | HTTP 采集 |
| `jq` | 是 | JSON 解析和渲染 |
| `dig` | 是 | Team Cymru、PTR、DNSBL |
| `link` | 是 | POSIX 硬链接工具（coreutils / macOS 自带） |
| `timeout` / `gtimeout` | 可选 | 没有则跳过 SMTP/25 |

Debian/Ubuntu：`sudo apt-get install -y curl jq dnsutils`。

## 报告里有什么

1. **网络与归属** — IPv4、IPv6（或不可用）、ASN、前缀、组织、国家，以及各源是否一致。
2. **风险属性** — 托管、代理、VPN、Tor、受控、匿名、proxycheck 分数、Tor Project 官方出口列表。
3. **PTR 与 DNSBL** — 能做正向确认就做；8 个 DNSBL 数据集（Spamhaus SBL/CSS/XBL 走 ZEN，以及 GBUdb Truncate、Mailspike、SpamCop、PSBL、blocklist.de）。未知不当成干净。
4. **邮件** — 只对 `smtp.freesmtpservers.com:25` 做一次 banner / EHLO / QUIT。不发信。
5. **流媒体** — Netflix、YouTube 的匿名流程。YouTube watch 页缺少强特征时回退官方 oembed；若 watch 页明确返回防机器人 `LOGIN_REQUIRED`，则保留为 `reachable_only`。
6. **AI** — ChatGPT、Gemini、Grok、Claude。状态为 `normal_flow`、`region_blocked`、`risk_blocked`、`reachable_only` 或 `failed`。
7. **综合结论** — 良好 / 一般 / 较差，并给出理由。仅 Hosting、仅 25 端口被墙，不会单独打成较差。

匿名检测只说明官方入口是否接受这个 IP 和地区，**不能**证明登录、片库、注册、支付或对话可用。

## JSON

`--json` 向标准输出打印一个紧凑对象，诊断信息走标准错误。顶层键：

`meta`、`network`、`sources`、`reputation`、`dnsbl`、`mail`、`streaming`、`ai`、`summary`

## 安全

- 不读 Cookie、账号、API 密钥或 SSH 私钥。
- 不发送 `MAIL FROM` / `RCPT TO` / `DATA`。
- 所有 `curl`、`dig` 都有超时；整次运行默认 90 秒上限（`RUN_MAX_SECONDS`，`0` 关闭）。
- HTTP 响应体有大小上限。第三方原文不会原样倒进终端。
- 本项目独立实现，与 [xykt/IPQuality](https://github.com/xykt/IPQuality) 无隶属关系。

## 测试

```bash
bash tests/run-fixture-tests.sh
```

本机需要 `jq`。测试基于 fixture，不要求公网 IP。

## 许可证

[MIT](LICENSE)
