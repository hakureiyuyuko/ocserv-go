# ocserv-go

用 Go 重写的 **Cisco AnyConnect / ASA 兼容 VPN 服务端**：协议层照旧（客户端不用改），
数据面换成 **gVisor 用户态 TCP/IP 栈** —— 所以**不需要 `/dev/net/tun`、不需要 `NET_ADMIN`、
不需要 `iptables` / `ip_forward`**，无特权 LXC / Docker / PaaS 里都能跑。

> 当前版本 **1.1.6**。这是一个**完整的独立实现**：Go 服务端 + 内置管理面板 + 安装脚本 +
> Docker 镜像，运行时不依赖 C 版 ocserv，也不需要 Node.js。

## 仓库结构

```
ocserv-go/          # Go 服务端源码（main.go、internal/、install.sh、Dockerfile、docker/entrypoint.sh）
docker-compose.yml  # 容器部署示例（数据挂到 ./data/）
ocserv-go/panel/    # 内置管理面板（Go API + 前端构建产物 webdist/，go:embed 进二进制）
web/                # 面板前端源码（Vue 3 + Vite）
.github/            # CI：推 v* tag 自动出双架构发行包、发布 Release 并推送 GHCR 镜像
```

> 服务端与面板现在是**同一个二进制**：`ocserv-go` 负责 VPN，`ocserv-go panel`
> 子命令负责管理面板。运行时不需要 Node.js（Node 只在构建前端时用到）。

---

## 它解决什么问题

传统 ocserv 依赖内核 TUN 设备把隧道里的 IP 包接进来，再靠 iptables 做 NAT 出网。这在
受限容器里直接用不了：要么拿不到 `/dev/net/tun`，要么没有 `NET_ADMIN`。

ocserv-go 把这两步都搬进进程：

```
AnyConnect 客户端
   │  TLS（控制） + DTLS（数据，可选）
   │  ASA 风格 webvpn 认证（HTML 表单 / XML）+ CSTP 帧
   ▼
ocserv-go
   ├─ 认证：bcrypt 或 ocpasswd 的 $5$/$6$ crypt
   ├─ CSTP：8 字节帧（"STF"+0x01 + 长度 + 类型）
   ├─ DTLS：Cisco 的「预共享主密钥恢复握手」
   └─ gVisor 用户态 TCP/IP 栈
        ├─ 客户端发来的 IP 包注入栈
        ├─ 栈里每条 TCP 连接 → 进程内 net.Dial 到真实目标 → 双向转发
        └─ 每条 UDP 流同理（DNS/QUIC 可用）
   ▼
宿主网络（普通 socket 出网，无需任何特权）
```

每个客户端连接独享一个用户态栈，地址按连接从池里分配。

## 和传统 ocserv（内核 TUN 方案）的区别

协议层是兼容的（AnyConnect/ASA 客户端不用改），实现完全独立，不共享代码、配置或服务脚本：

| | ocserv-go | 传统 ocserv（C 版） |
|---|---|---|
| 数据面 | gVisor 用户态栈，进程内直接 `net.Dial` 出网 | 内核 TUN + iptables NAT |
| 权限 | **无要求**（能监听端口即可） | 需要 `/dev/net/tun`、`NET_ADMIN`、`ip_forward` |
| 部署 | 单二进制 + 内置面板；systemd / OpenRC / Docker 都自带支持 | 发行版包 + 配置模板 + PAM 等系统依赖 |
| 管理面板 | 内嵌在同一个二进制里（Vue 前端 `go:embed`） | 需要另装（如 occtl/cockpit 或第三方面板） |
| 协议范围 | 只做 AnyConnect / ASA（CSTP + DTLS） | AnyConnect 与标准 OpenConnect 协议 |

---

## 快速开始

### 0. 用发行包安装（推荐）

从 [Releases](https://github.com/hakureiyuyuko/ocserv-go/releases) 下载对应架构：

```
ocserv-go-1.1.6-linux-amd64.tar.gz      # x86_64 基线（任何 x86-64）
ocserv-go-1.1.6-linux-amd64-v2.tar.gz   # x86-64-v2（SSE4.2/POPCNT，Nehalem 之后）
ocserv-go-1.1.6-linux-amd64-v3.tar.gz   # x86-64-v3（AVX2/BMI2，Haswell 之后）
ocserv-go-1.1.6-linux-arm64.tar.gz      # aarch64
ocserv-go-1.1.6-linux-armhf.tar.gz      # ARM32 硬浮点（Debian armhf，ARMv7 + VFPv3）
ocserv-go-1.1.6-linux-armel.tar.gz      # ARM32 软浮点（Debian armel，ARMv5+、armv6l）
ocserv-go-1.1.6-linux-mipsel.tar.gz     # MIPS32 小端（ramips / MT7620/7621/7628，mipsel_24kc 软浮点）
```

```bash
tar xzf ocserv-go-1.1.6-linux-amd64.tar.gz
cd ocserv-go-1.1.6-linux-amd64
sudo ./install.sh --domain vpn.example.com --user alice
```

> `amd64-v2` / `amd64-v3` 是 x86-64 微架构等级（对应 `GOAMD64`），CPU 支持时性能更好；
> 不确定就用 `amd64` 基线包。`armhf` / `armel` 的 `uname -m` 都是 `armv7l`，
> `install.sh` 会按系统里的硬浮点加载器自动区分；`armv6l` 老设备请用 `armel` 包。
> `mipsel` 面向 OpenWrt **ramips** 目标（MT7620/7621/7628，`mipsel_24kc` 软浮点）；
> OpenWrt 上 `uname -m` 通常显示 `mips`，`install.sh` 会按 mipsel 包处理——
> 只支持小端 MIPS，大端 mips 设备装上去会在启动校验时报架构不符。

`install.sh` 会自己判断环境：

- 按 `uname -m` 校验包内二进制能否执行（架构不符会直接报错，不会装错）
- 识别 **systemd**（Debian/Ubuntu）或 **OpenRC**（Alpine），写对应服务单元并开机自启
- 没有证书时生成自签 **RSA**（DTLS 需要）；`/etc/ocserv/ocpasswd` 为空时创建 `admin` 并打印密码
- 缺 `openssl` 时会尝试用 `apk/apt/dnf` 自动补装
- 支持 `--uninstall` 卸载（保留配置/证书/用户）

常用参数：`--domain` `--port` `--cert` `--key` `--users` `--net` `--ip` `--dns` `--mtu`
`--user` `--password` `--prefix` `--from-panel` `--no-migrate` `--no-start`。

> 已在**无特权 LXC** 里实测：Alpine 3.24（OpenRC）与 Debian 13（systemd）都能一键装好、
> 开机自启、TCP+UDP 监听并完成认证。

## 从老面板（Node 版）升级，自动迁移

`install.sh` 会先找 `/opt/ocserv-panel/config.json`（也可以用 `--from-panel DIR` 指定），
找到就按**迁移模式**安装，不用手动抄配置：

| 迁移什么 | 来源 | 结果 |
|---|---|---|
| 证书 | 老面板 `certFile` / `keyFile`（没有就找 `/etc/ssl/securev/<域名>/`） | 直接沿用，**不会用自签覆盖你的 Let's Encrypt 证书** |
| VPN 用户 | 老 `ocpasswd`（bcrypt / `$5$` / `$6$` 都认） | 原样保留，客户端密码不变 |
| 域名 / 端口 / 网段 / DNS / MTU | 老面板 `acmeDomain`、`goPort`、`goNet`、`goDNS`、`goMTU` | 沿用（显式传了参数则以参数为准） |
| 面板账号 | 老面板 `users`（scrypt） | 导入到内置面板，**密码不变**，登录名照旧 |
| 面板端口 | 老面板 `port` | 沿用（书签/反代不用改） |
| DNS 服务商 API Key | `/root/.acme.sh/account.conf` 里的 `SAVED_CF_Token` / `SAVED_Ali_*` / `SAVED_Tencent_*` / `SAVED_DP_*` | 写成 `/etc/ocserv-go/acme.env` + `acme.json`（provider 自动识别），**内置自动续期直接接管**，不用重新填 token |
| 老服务 | `ocserv` / `ocserv-nat` / `ocserv-panel` | **stop + disable / 移出 default 运行级**，文件不删（可回滚）；配置与单元备份到 `/var/backups/ocserv-go/migrate-<时间戳>/` |

细节：

```bash
sudo ./install.sh                       # 自动探测并迁移
sudo ./install.sh --from-panel /data/panel   # 老面板装在别处
sudo ./install.sh --no-migrate          # 不迁移、也不动老服务
```

- 老证书还有效时不会触发签发；剩余 ≤30 天时内置续期会用它接管的 API Key 自动换新
- 如果只找到老的 `ocserv` 服务、没有老面板配置，脚本不会动它，只提示你手动停用
  （避免误伤）；确认后 `systemctl disable --now ocserv ocserv-nat ocserv-panel`
- 回滚：`systemctl enable --now ocserv ocserv-nat ocserv-panel`
  （OpenRC：`rc-update add ocserv default && rc-service ocserv start`），
  再按需停掉 `ocserv-go` / `ocserv-go-panel`
- 已经装过 ocserv-go 的机器重跑 `install.sh`（升级/修复）时，会**沿用
  `/etc/ocserv-go/panel.json` 里的端口、网段、MTU、DNS、证书**，不会打回默认值；
  想改回默认就显式传对应参数




### 1. 编译

```bash
cd ocserv-go
go build -o bin/ocserv-go .
# 纯 Go，可静态：CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o ocserv-go .
```

### 2. 准备用户

```bash
./bin/ocserv-go hash '你的密码'          # 输出 $2a$… 一行
echo 'alice:$2a$10$…' > users.txt
```

也**直接兼容 ocserv 的 `ocpasswd`**（`user:*:$5$…` 或 `user:*:$6$…`），所以可以让面板
继续用 `/etc/ocserv/ocpasswd` 管理用户。

### 3. 证书

三种来源，任选：

```bash
# a) 已有证书
-cert /etc/ssl/securev/vpn.example.com/fullchain.pem -key …/privkey.pem

# b) 内置 Let's Encrypt（DNS-01，见下文）
ocserv-go -acme-once -acme-domain vpn.example.com -acme-dns cloudflare …

# c) 联调用自签
-self-signed -domain vpn.example.com
```

### 4. 运行

```bash
./bin/ocserv-go \
  -addr :443 -users users.txt \
  -cert fullchain.pem -key privkey.pem \
  -net 10.66.66.0/24 -ip 10.66.66.1 \
  -dns 1.1.1.1,8.8.8.8 \
  -mtu 1400 -dpd 30
```

### 5. Docker（Alpine 最小镜像，约 25 MB）

```bash
docker build -t ocserv-go ./ocserv-go
docker compose up -d                      # 用仓库根的 docker-compose.yml
docker compose logs -f | head -40         # 首次启动会打印 VPN 密码与面板 admin 密码
```

镜像里只有静态二进制 + `ca-certificates` + `tzdata`。**不需要** `--privileged`、
**不需要** `--device /dev/net/tun`、**不需要** `--cap-add`、**不需要** `ip_forward`。

容器里没有 systemd（面板也会自动探测），入口脚本显式用**面板托管模式**跑，行为最确定：

```
PID 1  ocserv-go panel -supervise     # 内置面板 + 托管 VPN 子进程
  └──  ocserv-go -addr :443 ...       # 真正的 VPN 进程（随面板启动/重启）
```

面板的「启动 / 停止 / 重启」直接作用于子进程，3 秒自动拉起；「服务日志」读子进程输出
（同一份内容也写进 `docker logs`）。「服务配置」保存后点「保存并重启服务」即时生效。

| 端口 | 用途 |
|---|---|
| 443/tcp | CSTP：登录 + TCP 数据面 |
| 443/udp | DTLS 数据面（不放行就只能跑 TCP） |
| 19999/tcp | 管理面板（建议只绑 `127.0.0.1`，用 SSH 隧道或反代访问） |

数据都在挂载目录里，备份/迁移直接打包：

| 容器路径 | 内容 |
|---|---|
| `/etc/ocserv-go` | 面板配置 `panel.json`、连接日志、ACME 状态与凭据、登录页素材 |
| `/etc/ocserv` | 用户库 `ocpasswd` |
| `/etc/ssl/securev` | 证书（按域名分目录） |

首次启动的环境变量（**只在 `panel.json` 不存在时生效**，之后请到面板「设置」里改）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `DOMAIN` | `vpn.example.com` | 域名（自签证书 CN/SAN，证书目录按它命名） |
| `VPN_PORT` | `443` | VPN 端口 |
| `VPN_NET` | `10.66.66.0/24` | 客户端网段（服务端取第一个地址） |
| `VPN_IP` | 网段第一个 | 手动指定隧道内服务端地址 |
| `VPN_DNS` | `1.1.1.1,8.8.8.8` | 下发 DNS |
| `VPN_MTU` | `1400` | 隧道 MTU |
| `VPN_USER` / `VPN_PASSWORD` | `admin` / 随机 | 首个 VPN 用户（仅用户库为空时创建） |
| `PANEL` | `1` | `0` = 只跑 VPN，不启动面板（此时按上面的变量直接传参） |
| `PANEL_LISTEN` | `:19999` | 面板监听地址（改端口时把 `PANEL_PORT` 一起改，健康检查用它） |
| `PANEL_USER` / `PANEL_PASSWORD` | `admin` / 随机 | 面板账号（仅首次初始化） |
| `TZ` | `Asia/Shanghai` | 日志时区 |

补一个用户（不用进容器）：

```bash
docker exec ocserv-go ocserv-go hash '新密码'   # 打印 bcrypt 哈希
# 或者直接进面板「VPN 用户」添加（热加载，不用重启）
```

加固：gVisor 用户态栈不需要任何 capability。若把 `VPN_PORT` 改成 4443，
可以加 `--cap-drop ALL --security-opt no-new-privileges`；绑 443 则需要
`CAP_NET_BIND_SERVICE`，或把 `net.ipv4.ip_unprivileged_port_start` 设为 0
（`docker-compose.yml` 里有注释好的写法）。镜像默认以 root 运行，只是为了绑 443。

升级：`docker compose pull && docker compose up -d --build`，数据在挂载目录里不会丢。
多架构：`docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 -t ... --push ./ocserv-go`。

### 6. 浏览器预览（只看页面）

```bash
./bin/ocserv-go -http -addr :8080 -users users.txt
```

打开 <http://localhost:8080/> 会像真机一样跳到 `/+CSCOE+/logon.html` 登录页，登录后进
`/+CSCOE+/portal.html`。`-http` 仅用于预览，真实客户端必须走 TLS。

---

## 命令行参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-addr` | `:443` | 监听地址（TCP） |
| `-cert` / `-key` | — | TLS 证书 / 私钥 |
| `-users` | 必填 | 用户文件（`user:hash` 或 ocpasswd 的 `user:group:hash`） |
| `-net` | `10.66.66.0/24` | 客户端地址池 |
| `-ip` | `10.66.66.1` | 隧道内服务端地址（必须在池内） |
| `-dns` | `1.1.1.1` | 下发给客户端的 DNS（逗号分隔，最多 2 个） |
| `-mtu` | `1400` | 隧道 MTU |
| `-dpd` | `30` | 保活间隔：2×dpd 没收到包就发 DPD，3×dpd 没收到 TCP 包就断开；0 关闭检测 |
| `-mobile-dpd` | `30` | 移动端 DPD 间隔（秒；0 = 用 `-dpd`） |
| `-idle-timeout` | `0` | 多久没有用户数据就断开（秒；0 = 不限制） |
| `-mobile-idle-timeout` | `0` | 移动端空闲断开阈值（秒；0 = 用 `-idle-timeout`） |
| `-switch-to-tcp-timeout` | `25` | DTLS 静默多少秒后数据改走 TCP（0 = 不切换） |
| `-socks` | — | 出网走 SOCKS5（TCP；UDP 直连） |
| `-self-signed` | false | 无证书时生成自签 |
| `-domain` | `ocserv-go.local` | 自签证书 CN / 下发默认域 |
| `-style` | `asa` | 登录风格：`asa`（模拟 Cisco ASA）或 `ocserv`（标准 XML） |
| `-dtls` | true | 启用 DTLS 数据面 |
| `-dtls-port` | 同 `-addr` | DTLS 端口 |
| `-conn-log` | `/etc/ocserv-go/connections.jsonl` | 连接日志（JSONL，只记连接成功；空=关闭） |
| `-online-file` | `/run/ocserv-go/online.json` | 在线用户快照（默认写 tmpfs，不占闪存；空=不写） |
| `-assets` | `/etc/ocserv-go/assets` | 用户上传的 Cisco 登录页资源目录（图片/CSS/logon.html） |
| `-icmp-echo` | true | 客户端 ping 由服务端本地应答（echo reply，延迟 = 客户端到网关 RTT）；`false` 则不代答 |
| `-http` | false | 明文 HTTP 预览模式（仅看页面） |
| `-v` | false | 详细日志 |
| `-version` | — | 显示版本 |
| `-acme-once` | false | 申请/续期证书后退出 |
| `-acme-domain` / `-acme-email` | — | ACME 域名 / 账号邮箱 |
| `-acme-dns` | — | `cloudflare` / `alidns` / `tencentcloud` / `dnspod` |
| `-acme-cache` | `/etc/ocserv-go/acme` | ACME 账号与缓存目录 |
| `-acme-env` | `/etc/ocserv-go/acme.env` | 凭据文件（`KEY=VALUE`） |
| `-acme-staging` | false | 用 LE staging |
| `-acme-key-type` | `rsa2048` | 证书密钥类型（`ec256` 亦可，但 DTLS 需 RSA） |
| `-acme-auto` | true | 自动续期：按 `-acme-state` 检查，剩余 ≤30 天用内置 lego 续期 |
| `-acme-state` | `/etc/ocserv-go/acme.json` | 自动续期配置（域名/服务商/邮箱/凭据路径，面板签发时写入） |

---

## 两种登录风格

### `asa`（默认）：模拟 Cisco ASA

按照对真实 ASA 的抓包实现，路径与响应都对齐：

| 请求 | 行为 |
|---|---|
| `POST /`（XML init） | 404（真机就是不接受） |
| `GET /` | AnyConnect UA → 302 `/+webvpn+/index.html` + `tg=` cookie；浏览器 → JS 跳 `/+CSCOE+/logon.html` |
| `GET /+webvpn+/index.html` | `text/xml`、`X-Transcend-Version: 1`、裸 `<auth id="main">` |
| `POST /+webvpn+/index.html` | 表单提交；失败插 `<error id="15" param1="" param2="">Login failed.</error>`；成功 `id="success"` + `webvpn` cookie |
| `GET /+CSCOE+/logon.html` | 浏览器登录页（`unicorn_form`、csrf_token、USERNAME/PASSWORD、#858A91 边框） |
| 静态资源 | `logon_custom.css` / `portal.css` / `win.js` / `csco_logo.gif` / `login-header-*.jpg` 均 200 |
| `CONNECT /CSTP`（或 `/CSCOSSLC/tunnel`） | 200 CONNECTED + `X-CSTP-*` / `X-DTLS-*`，之后是 CSTP 二进制流 |

页面骨架与真机一致，但**样式和图片是自绘占位**，不随包分发 Cisco 的商标或资源；
也不内置任何具体站点的权限组名。

### `ocserv`：标准 XML 流程

`POST /` → `auth-request`，`POST /auth` → `auth-reply`（`<auth id="success"/>`）。

---

## DTLS

Cisco 的 DTLS 不是普通握手：客户端在 `CONNECT` 里用 `X-DTLS-Master-Secret` 给出
48 字节主密钥，双方据此做**恢复握手**。

实现方式：

1. 读 `X-DTLS-Master-Secret`（96 hex）
2. 生成 32 字节会话 ID，用 `X-DTLS-Session-ID` 下发
3. 把主密钥按会话 ID 预置进 pion/dtls 的 `SessionStore`，握手走恢复流程
4. 数据面切到 UDP：DTLS 上帧格式是 **`[1 字节类型][负载]`**（不是 8 字节 CSTP 头）
5. 控制帧（DPD/保活）仍走 TCP；MTU 探针按原长度回 `type=4`

协商头：

```
X-DTLS-Session-ID: <64 hex>
X-DTLS-Port: 443
X-DTLS-12: 1
X-DTLS-DPD: 30
X-DTLS-MTU: 1400
X-DTLS12-CipherSuite: ECDHE-RSA-AES256-GCM-SHA384
```

> **需要 RSA 证书**（Cisco 用 ECDHE-RSA 套件）。ECDSA 证书时自动禁用 DTLS 并打日志；
> 面板在 `backend=go` 时会用 RSA（ACME 2048 / 自签 rsa:2048）。

## 连接保活与死链检测（手机熄屏 / 换网恢复）

手机熄屏、Wi-Fi 与蜂窝切换后，旧的 TCP 和 DTLS 都可能变成"黑洞"——内核不报错，客户端却
以为还连着，表现就是**显示已连接、但没有流量**。这里的行为对齐原版 ocserv 的
`periodic_check()`：

- 每条隧道记录**最近一次收到 TCP 帧 / DTLS 包 / 用户数据**的时间
- `2×dpd` 没收到包 → 主动发 DPD 探测；TCP 走 CSTP 帧，DTLS 按数据 MTU 填长度（兼做 PMTU 探测）
- `3×dpd` 没收到 **TCP** 包 → 判定隧道死亡，断开并打日志
- `3×dpd` 没收到 **UDP** 包 → 日志提示 DTLS 超时，**数据改走 TCP**；保留 DTLS 以便客户端
  恢复后继续用（客户端重新握手也会被接上）
- `-switch-to-tcp-timeout`（默认 25 秒）：DTLS 静默超过这个时间，数据就先走 TCP，不必等到
  3×dpd；客户端再发 UDP 包会自动切回 DTLS
- `-idle-timeout`：可选，超过这么久没有**用户数据**就断开（默认 0 = 不限，避免误踢挂机连接）
- 移动端识别：`X-CSTP-Device-Platform: android/apple-ios` 或 `X-CSTP-License: mobile` 或 UA
  里带 Android/iPhone/iPad，命中后用 `-mobile-dpd` / `-mobile-idle-timeout`
- 下发的 `X-CSTP-DPD` / `X-DTLS-DPD` / `X-CSTP-Idle-Timeout` 都按实际配置生成

默认值（`dpd=30`）下，客户端失联约 **90 秒**后服务端会断开并释放会话；原来是"只要内核
keepalive 不杀（默认 2 小时）就一直挂着"。实测（`-dpd 3`）：静默客户端 9 秒断开；按 DPD
回包的客户端活过 20 秒、停止回包后约 9 秒断开；`-dpd 0 -idle-timeout 5` 时 5 秒空闲断开。

日志样例：

```
保活: 发 TCP DPD（用户=alice）               # -v 时才打
DPD 超时：90 秒没收到 TCP 包（3×dpd=90 秒），断开隧道（用户=alice 客户端=10.66.66.2）
DTLS 超时：90 秒没收到 UDP 包（3×dpd=90 秒），数据改走 TCP（保留 DTLS 等待恢复）（用户=alice …）
空闲超时：1200 秒没有用户数据（阈值 1200 秒），断开隧道（用户=alice …）
```

> 服务端负责"尽快判定死链 + 回落到 TCP"；最终重新连接仍由客户端决定（AnyConnect 自己的
> DTLS 回退/重连逻辑）。这套机制把"无感知的死连接"窗口从小时级压到 1～2 分钟。

## ICMP 应答（ping 延迟）

有些应用（游戏、测速、连通性探针）会先 ping 一个外部地址来判断链路质量。隧道内的
ping 如果被丢掉、或者绕到真实目的地，测出来的数字要么超时、要么包含整段公网 RTT。

`-icmp-echo`（默认开启）让服务端**本地代答**：客户端发出的 ICMP echo request
（目标地址任意，含外部地址）直接由服务端生成 echo reply，源地址就是被 ping 的地址，
原样回显 identifier / sequence / 负载。

效果：

- ping 任何地址都有应答，不依赖目标主机是否响应；
- 测到的延迟就是**客户端 ↔ 网关**的真实 RTT（不含公网绕行），正好是这类应用
  “到网关延迟”的口径；
- 除链路本身丢包外，丢包率为 0。

关闭：`-icmp-echo=false`，此时 echo request 按普通数据包处理（送进网络栈，
通常因无法路由而被丢弃）。

---

## CSTP 头格式（TCP）

```
'S' 'T' 'F' 0x01 | 长度(大端, 字节 4-5) | 类型(字节 6) | 0(字节 7) | 负载
```

类型：`0` 数据、`3` DPD 请求、`4` DPD 应答、`5` 断开、`7` 保活、`8` 压缩、`9` 踢下线。

---

## 内置 Let's Encrypt（DNS-01）

用 [lego](https://github.com/go-acme/lego) 在进程内签发，**不需要 acme.sh、不需要 80 端口**。

```bash
cat > /etc/ocserv-go/acme.env <<'EOF'
CF_DNS_API_TOKEN=xxxxx
EOF
chmod 600 /etc/ocserv-go/acme.env

ocserv-go -acme-once -acme-domain vpn.example.com -acme-dns cloudflare \
  -acme-env /etc/ocserv-go/acme.env -acme-cache /etc/ocserv-go/acme \
  -cert /etc/ssl/securev/vpn.example.com/fullchain.pem \
  -key  /etc/ssl/securev/vpn.example.com/privkey.pem
```

| 服务商 | `-acme-dns` | 环境变量 |
|---|---|---|
| Cloudflare | `cloudflare` | `CF_DNS_API_TOKEN`（或 `CLOUDFLARE_DNS_API_TOKEN`） |
| 阿里云 DNS | `alidns` | `ALICLOUD_ACCESS_KEY` + `ALICLOUD_SECRET_KEY` |
| 腾讯云 DNSPod（API 密钥） | `tencentcloud` | `TENCENTCLOUD_SECRET_ID` + `TENCENTCLOUD_SECRET_KEY` |
| DNSPod Token | `dnspod` | `DNSPOD_API_KEY`（`ID,Token`） |

账号密钥与注册信息缓存在 `-acme-cache`，重复运行复用同一账号（已有账号会先校验再复用，
不会再调 new-acct）；账号失效时自动换新密钥重新注册。`-acme-staging` 可打测试环境。
默认签发 **RSA 2048**（DTLS 需要）。

**多域名**：`-acme-domain` 支持逗号分隔（如 `-acme-domain vpn.a.com,vpn.b.com`），
面板证书页也可以一次填多个域名，它们会写进同一张证书的 SAN；每个域名都必须能通过 DNS-01 验证。
（不支持 `*.example.com` 通配符。）

---

## 证书自动续期（免维护）

只要证书是由**面板的「内置 Let's Encrypt」**签发的，续期就是全自动的：

- 面板签发成功后会写入 `/etc/ocserv-go/acme.json`（域名列表/服务商/邮箱/凭据路径）和
  `/etc/ocserv-go/acme.env`（凭据，0600）；
- 守护进程启动时检查一次，之后每 **6 小时**检查一次；剩余 **≤30 天**就用内置 lego 自动续期；
- **多域名证书**续期时会带上 `acme.json` 里的全部域名（`domains` 字段，旧文件只有单个 `domain` 时也兼容）；
- 续期结果**原子写入**证书文件，TLS/DTLS 都是每次握手取当前证书，所以**不需要重启、不会断线**；
- 面板「证书」页会显示「自动续期：已启用 · 服务商 · 剩余 ≤30 天自动续」。

相关参数：`-acme-auto`（默认开）、`-acme-state`（默认 `/etc/ocserv-go/acme.json`）。

手动触发一次检查：重启服务即可（启动即检查）。

> 从 acme.sh 迁移过来时要注意：acme.sh 会自己续期并在续期后重启服务。两者同时开会导致重复签发，
> 建议把 acme.sh 的 cron 停掉（`crontab -l | grep -v acme.sh | crontab -`），由 ocserv-go 接管。

---

## 内置管理面板

面板和 VPN 是同一个二进制，运行时不需要 Node：

```bash
sudo ocserv-go panel -config /etc/ocserv-go/panel.json     # 默认 :19999
```

安装脚本会自动完成这些事：生成 `/etc/ocserv-go/panel.json`、建一个 `admin` 账号并打印随机密码、
写 `ocserv-go-panel.service` 并开机自启。

面板会自己探测环境再决定怎么管 VPN，不用手选：

| 环境 | 判定依据 | 服务控制 | 服务日志 | 「服务配置」保存 |
|---|---|---|---|---|
| systemd | `systemctl` 且 `/run/systemd/system` 存在 | `systemctl start/stop/restart` | `journalctl -u ocserv-go` | 重写 systemd 单元 |
| OpenRC（Alpine） | `rc-service`、`/run/openrc` 存在且 `/etc/init.d/<服务>` 存在 | `rc-service ocserv-go ...` | `/var/log/ocserv-go.log` | 重写 `/etc/init.d/ocserv-go` 并加入 `default` 运行级 |
| 都没有（精简容器） | 以上都不满足 | **自动进入托管模式**：面板自己拉起/重启 VPN 子进程 | 子进程输出（同时也在 `docker logs`） | 参数存进 `panel.json`，不写 init 脚本 |

所以在裸容器里直接跑 `ocserv-go panel` 也不会再出现
`start 失败: exec: "systemctl": executable file not found in $PATH` —— 没有 init 系统就自动托管。
想强制托管（比如容器里同时装了 openrc 包）加 `-supervise`。

命令行参数：

| 参数 | 说明 |
|---|---|
| `-config` | 配置文件（默认 `/etc/ocserv-go/panel.json`） |
| `-listen` | 监听地址，覆盖配置 |
| `-init` | 只生成/保存配置后退出（安装脚本用） |
| `-set-password user:pw` | 重置面板账号密码（配 `-init` 一起用则改完退出） |
| `-supervise` | **容器模式**：面板自己托管 VPN 子进程，不依赖 systemd / journalctl（镜像入口即用这个） |
| `-resanitize` | 对已上传的 `+CSCOE+/*.html` 重新脱敏后退出 |
| `-import <旧配置>` | 从旧 Node 面板的 `config.json` 迁移端口/账号/证书路径（旧面板密码是 scrypt，本面板会兼容校验，无需重设） |

面板功能：

- **概览**：服务状态、证书剩余天数、用户数、当前监听
- **VPN 用户**：增删用户、重置密码（写 `ocpasswd`，**改完立即生效**，靠文件热加载）
- **证书**：查看当前证书、自签、上传 PEM、内置 Let's Encrypt（DNS-01）；
  域名一栏可填**多个**（逗号/空格分隔），会签进同一张证书的 SAN，第一个作为主域名/CN；
  证书文件沿用现有路径，所以增加域名时 VPN 热加载即可生效（不用改服务单元）
- **服务配置**：域名/端口/网段/MTU/DNS → 重写 systemd 单元并可一键重启
  （容器模式下没有单元，参数存进 `panel.json`，重启的是托管子进程）
- **连接日志**：只有**连接成功**的会话才会记录（时间 / 用户 / 来源 IP / 归属地 / 运营商 ASN），
  支持搜索与 10 秒自动刷新
- **在线用户**：当前在线会话列表（用户名 / 在线时长 / 用户 IP / IP 归属地 / VPN IP / RX·TX 流量 /
  客户端类型），每 5 秒自动刷新
- **日志**：`journalctl -u ocserv-go`；容器模式读子进程输出（同时也在 `docker logs` 里）
- **面板设置**：改面板密码、查看路径

配置文件示例（`/etc/ocserv-go/panel.json`，0600）：

```json
{
  "title": "ocserv-go 管理面板",
  "listen": ":19999",
  "service": "ocserv-go",
  "bin": "/usr/local/bin/ocserv-go",
  "usersFile": "/etc/ocserv/ocpasswd",
  "certFile": "/etc/ssl/securev/vpn.example.com/fullchain.pem",
  "keyFile": "/etc/ssl/securev/vpn.example.com/privkey.pem",
  "domain": "vpn.example.com",
  "vpnPort": 443,
  "vpnNet": "10.66.66.0/24",
  "vpnMtu": 1400,
  "vpnDns": ["1.1.1.1"],
  "onlineFile": "/run/ocserv-go/online.json"
}
```

### 登录页外观（素材由用户自己提供）

本项目**不自带**任何 Cisco 图片 / CSS（厂商素材，不随仓库分发）。想还原手上设备的外观，
可以自己从设备抓取后打包上传：

```bash
# 在与你设备同网段的一台 Linux/macOS 上执行，BASE 换成设备地址
BASE=https://192.168.1.1
for p in /+CSCOE+/logon.html /+CSCOE+/logon_custom.css /+CSCOE+/win.js \
         /+CSCOU+/csco_logo.gif /+CSCOU+/login-header-icon.jpg \
         /+CSCOU+/login-header-middle.jpg /+CSCOU+/login-header-end.jpg; do
  mkdir -p ".$(dirname "$p")"
  curl -sk "$BASE$p" -o ".$p" || true
done
# 抬头蓝色 Banner 的背景图（缺了它 Banner 是空白的）
curl -sk "$BASE/+CSCOU+/gradient.gif?r=255&g=255&b=255" -o ".+CSCOU+/gradient.gif" || true
tar czf cisco-assets.tar.gz +CSCOE+ +CSCOU+
```

然后在面板「登录页外观」页上传这个包（或 `POST /api/assets`，multipart 字段名 `file`）。

服务端行为：

- 先查 `/etc/ocserv-go/assets/<路径>`（即 `-assets` 目录），命中就直接回文件（自动按扩展名给
  Content-Type、带 1 小时缓存）；
- 没命中就回内置占位（1×1 像素图、最小 CSS）；
- 登录页抬头 Banner 靠 `+CSCOU+/login-header-*.jpg` + `+CSCOU+/gradient.gif`（真机页面里写作
  `gradient.gif?r=255&g=255&b=255`，抓取要带 query，存成 `gradient.gif` 即可）；
- 如果包里有 `+CSCOE+/logon.html`，**整页替换**登录页（表单字段仍需 `username` / `password`，
  POST 到 `/+webvpn+/index.html`，与本项目兼容）；
- 只接受 `+CSCOT+` / `+CSCOU+` / `+CSCOE+` 下的路径；拒绝绝对路径、`..`、软链、设备文件；
  总量 ≤ 32MB、单文件 ≤ 8MB、文件数 ≤ 500；包里多带的 README/`.DS_Store` 会被忽略；
- **自动脱敏**：`+CSCOE+/*.html` 里的**连接组名会被替换成固定的 `HetraVPN_Group`**
  （删除原有的 `<option>`、`group_list` 隐藏域，并在全文其它位置清理掉原组名），
  避免把你（或对方）设备的连接组名公开到登录页上。

面板接口：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/assets` | 列出已导入文件、是否含 logon.html、限额 |
| POST | `/api/assets` | 上传 `.tar.gz`（字段 `file`）并解包 |
| DELETE | `/api/assets` | 清空，恢复内置占位页 |

### 连接日志

服务端在**隧道建立成功**时追加一行到 `-conn-log`（默认 `/etc/ocserv-go/connections.jsonl`，0600），
格式为 JSONL：

```json
{"time":"2026-11-16T12:39:47Z","user":"alice","ip":"106.88.222.150",
 "country":"China","region":"Sichuan","city":"Jiulong","isp":"China Telecom","asn":"4134"}
```

- 认证失败、只做了 HTTP 请求没建隧道的，都不会记录；
- 归属地来自 [ip.sb 免费 API](https://ip.sb/api/)（`/geoip/<ip>`，无需 key，限流 100 次/分/来源 IP）：
  **私有/环回地址不查询**，结果缓存 24 小时，查询失败只记录 `geoError` 字段，不影响连接；
- 文件超过 5MB 自动轮转为 `connections.jsonl.1`。

面板「连接日志」页读取该文件（`GET /api/connections?limit=&q=`，支持按 用户/IP/省市/运营商 搜索）。

### 在线用户（当前会话）

VPN 进程维护在线会话（用户名、对端 IP、VPN IP、开始时间、RX/TX 字节数、客户端类型、是否走 DTLS），
每 **2 秒**把快照原子写到 `-online-file`（默认 `/run/ocserv-go/online.json`，0600）——systemd 和
OpenRC 的 `/run` 都是 **tmpfs**，2 秒一次的心跳不会产生任何闪存擦写，重启自动清空（反正也没有会话可保留）；
面板读这个文件（`GET /api/online`）并补 IP 归属地，所以**不需要 VPN 和面板在同一个进程**，
systemd 本机部署与容器（同一个 `/etc/ocserv-go` 卷）都能用。

- **在线时长** = 当前时间 − 建立时间
- **RX / TX** 只统计**用户数据**字节（CSTP/DTLS 里的 IP 包），不含 DPD/控制帧；RX=客户端→服务端，TX=服务端→客户端
- **客户端类型** 从 CONNECT 的 UA / `X-CSTP-Device-Platform` 推断（如 `AnyConnect 5.1.19.1915 (Android)`、
  `openconnect 9.12`），末尾的 UDP/TCP 标记表示数据面是否已建立 DTLS
- **IP 归属地** 走 ip.sb（私有/环回地址不查询），24 小时缓存；查询失败只显示「—」不影响页面
- 快照超过 **15 秒**没更新（VPN 停了/崩了）会显示「快照已过期」，不把旧会话当在线
- **容器**：容器的 `/run` 默认不是 tmpfs，`docker-compose.yml` 已加 `tmpfs: - /run/ocserv-go:mode=700`；
  不用 compose 可以 `--tmpfs /run/ocserv-go:mode=700`，或把 `onlineFile` 指向 `/dev/shm/ocserv-go/online.json`
- **不要直接写 `/tmp/online.json`**：`/tmp` 是全局可写目录，root 写固定文件名有符号链接/占位攻击风险；
  真要用 `/tmp` 也放在 0700 的子目录（如 `/tmp/ocserv-go/online.json`）
- **升级兼容**：旧 `panel.json` 里如果已经存了 `/etc/ocserv-go/online.json`，加载时会自动迁到
  `/run/ocserv-go/online.json`（自定义路径如 `/dev/shm/...` 不会被改）

### 前端开发

前端源码在 `web/`（Vue 3 + Vite）：

```bash
cd web && npm install
npm run dev      # 开发：热更新，API 转发到 127.0.0.1:19999
npm run build    # 产物输出到 ocserv-go/panel/webdist/（已入库，go build 不需要 Node）
```

构建产物提交进仓库，所以**用发行版的人完全不用装 Node**；只有改前端时才需要 `npm`。

---

## 验证过什么

`go test ./...`：

- `internal/cstp`：TCP 帧往返、非法魔数、超长拒绝
- `internal/acxml` / `internal/asa`：认证 XML 解析、登录页/错误码/成功响应
- `internal/ippool`：分配/释放/耗尽/非法配置
- `internal/auth`：bcrypt、ocpasswd 的 `user:*:$5$…`、错误密码拒绝
- 根包 `TestTunnelTCP`：ocserv 风格完整链路（TLS 认证 → CONNECT → CSTP → 客户端 gVisor 栈
  → 服务端用户态栈 → 访问宿主 HTTP 服务 → 内容回传）
- 根包 `TestASAStyle`：ASA 风格完整链路（302 → 登录 XML → 错误 → 成功 → 带 cookie 的
  CONNECT → 隧道 UDP 往返）

真客户端（openconnect 9.12）实测：

```
Established DTLS connection (using GnuTLS). Ciphersuite (DTLS1.2)-(ECDHE-RSA)-(AES-256-GCM).
Configured as 10.66.66.2, with SSL connected and DTLS connected
```

连接持续 20 秒无重连；以 `nobody` 用户启动也能正常服务（验证无特权）。

部署方式也逐项跑过：

- **systemd**（Debian 系）与 **OpenRC**（Alpine 3.24，含新版面板的 `rc-service` 服务控制、
  `/var/log/ocserv-go.log` 日志页、设置页保存并重启）——都是 `install.sh` 装完即可用
- **Docker**：Alpine 最小镜像（约 25 MB，`CGO_ENABLED=0`），面板托管模式启停 VPN，
  TCP+UDP 443 与面板端口都实测，`docker stop` 优雅退出
- **ARM32**：`armhf`（`GOARM=7`）在 QEMU armv7 容器里跑通安装、认证、CSTP 隧道与 ICMP 应答；
  `armel`（`GOARM=5`）跑通安装与启动，两个包都是 32 位静态 ELF，`install.sh` 能按系统区分
- **x86-64 微架构包**：`amd64-v2` / `amd64-v3` 的 buildinfo 里确认带 `GOAMD64=v2/v3`，
  `v3` 包在本机（Haswell+）跑通完整协议
- 真机协议探针：`init → auth-request`、`/auth → complete`（带 `&sh:`）、`CONNECT 200`、
  隧道内 ICMP echo 应答，每版发版前复测
- 保活/死链：静默客户端 3×dpd 断开、回 DPD 的客户端不掉线、`-idle-timeout` 生效；
  真 openconnect 9.12 建立 DTLS 后丢 UDP 12 秒，服务端按 3×dpd 提示 DTLS 超时、TCP 控制面不受影响

## 已知限制

- **仅 IPv4**；IPv6 包丢弃
- **只实现 AnyConnect/ASA 协议**（标准 OpenConnect 协议不在范围内）
- 无压缩（CSTP 压缩帧未实现）
- 路由固定全局，不下发 split include/exclude
- ICMP 由服务端本地代答（ping 任意地址都回，延迟=到网关 RTT；`-icmp-echo=false` 关闭）
- 出网源地址是运行本进程的机器（上游看到宿主 IP）
- 认证状态按连接维护，没有 `session-timeout`（到期强制重新认证）；可用 `-idle-timeout` 回收无流量会话
- 无带宽限制、无多用户审计
- DTLS 需要 RSA 证书

## 目录结构

```
ocserv-go/
├── main.go              # 入口：TLS + HTTP(webvpn) + CSTP/DTLS 隧道
├── internal/
│   ├── asa/             # Cisco ASA 风格页面与 XML
│   ├── acxml/           # ocserv 风格 XML 认证
│   ├── auth/            # 用户库（bcrypt / crypt）
│   ├── cstp/            # CSTP 帧 + DTLS 数据报
│   ├── dtlsx/           # pion/dtls 封装 + 会话预置
│   ├── usrnet/          # gVisor 用户态栈 + TCP/UDP 代理
│   ├── ippool/          # 客户端地址池
│   └── acme/            # 内置 Let's Encrypt（lego）
├── panel/supervisor.go  # 容器模式：面板托管 VPN 子进程（无 systemd）
├── docker/entrypoint.sh # 容器入口：首启建证书/用户/面板配置，然后托管运行
├── Dockerfile           # Alpine 最小镜像（多阶段构建，CGO_ENABLED=0）
└── README.md            # 包级说明（指向本文件）
```

## 路线图

- [ ] 面板里给 `-icmp-echo` 加开关（目前是命令行参数）
- [ ] IPv6 隧道
- [ ] CSTP 压缩
- [ ] split 路由（按用户/组）
- [ ] 带宽限制与在线审计
- [x] 多架构镜像与 CI（Alpine 最小镜像 + `go test`）
- [ ] 面板里显示内置 ACME 的账号/到期信息

## 安全说明

- **面板密码**：1.1.4 起用 **bcrypt(cost=12)** 存储；从旧面板迁移来的 scrypt 账号、以及
  1.1.4 之前的加盐 SHA-256 账号，**首次登录成功后会就地升级**（旧摘要只用于校验，不写新值）
- **证书路径**：域名做主机名白名单校验（字母数字/点/横线/下划线），证书只能写进
  `/etc/ssl/securev/<域名>/`，`../` 一类输入会被直接拒绝
- **登录页素材**：解包/读取都走 `os.Root`，`..`、绝对路径、软链逃逸都会被拒绝；单文件/总量/文件数有上限
- **Cookie**：面板 `sid` 为 `HttpOnly + SameSite=Strict`，HTTPS 下自动加 `Secure`；
  登录页 `webvpnlogin` 也加了 `HttpOnly`
- **部署建议**：面板 19999 只绑 `127.0.0.1`/内网，用 SSH 隧道或反代加 TLS；VPN 端口对公网开放时
  记得同时放行 TCP 与 UDP（DTLS）
- CodeQL 告警已逐条审计：路径注入/弱哈希/Cookie 均已修；仅保留「兼容旧摘要的 SHA-256 校验」
  这一处（代码注释已说明，登录即升级到 bcrypt）

## 许可

[AGPL-3.0-or-later](LICENSE)。
