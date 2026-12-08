# SSHGuard

SSHGuard 在本机观察 SSH、Fail2ban 与管理员指定的配置文件，通过 Telegram `sendMessage` 发送通知。所有节点各自部署，可以共用一个 Bot Token。程序不提供 Bot 命令、Webhook、远程控制或断开/封禁操作。

功能：

- SSH 登录成功通知，支持 PAM Socket 与认证日志两种来源；IPv6 来源按 `[地址]:端口` 显示。
- 认证失败告警：`off`（默认）、`aggregate`、`immediate`。
- 可选的本机会话快照与历史，支持只读 `-sessions` / `-history` 查询。
- 可选的本机文件变更观察（例如 `sshd_config`）。
- 可选的 Fail2ban 封禁/解封观察。

默认保持已有安装原先的通知体验：失败告警、本地状态、退出通知、文件观察和 Fail2ban 观察都需要显式启用。

**源码功能与发布资产的区别：** 本仓库源码包含上述新增集成能力；`install.sh` 目前仍指向现有 `v0.0.2` release 标签，通过安装脚本下载的二进制不包含本分支新增功能。只有从本分支源码构建，或发布包含这些改动的新版本并同步更新安装脚本后，安装出的程序才会具备这些能力。

## 安装与更新

预编译文件支持 Linux amd64。需要 root 权限、systemd、Telegram Bot Token 和 Chat ID。

```bash
curl -fsSL https://raw.githubusercontent.com/Flyinsky2004/SSHGuard/main/install.sh | sudo bash
```

安装脚本会检测 `/opt/SSHGuard/sshguard`、systemd 服务以及新旧环境文件。已有安装会自动更新到 v0.0.2，并保留 Telegram 凭据及运行模式；旧配置中的 `SSHGUARD_TOKEN`、`SSHGUARD_CHAT_ID` 和 `SSHGUARD_LOG` 会转换为新版变量，`SSHGUARD_ALIAS` 会保留。如果旧配置确实缺少凭据，更新时会在终端提示补录。首次安装进入交互式配置。旧版 `/etc/sshguard.env` 会迁移到 `/etc/sshguard/env`。旧版仅支持日志模式，因此迁移时继续使用日志模式，不需要改动 PAM 配置。

更新不会清空已有的其他环境变量。服务单元使用 `StateDirectory=sshguard` 与 `StateDirectoryMode=0700`，因此本地状态可以写入 `/var/lib/sshguard`，同时保持 `ProtectSystem=strict`。安装器不会无条件扩大 systemd 的读取权限。

只允许更新已有安装时使用：

```bash
curl -fsSL https://raw.githubusercontent.com/Flyinsky2004/SSHGuard/main/install.sh | sudo bash -s -- --update
```

发布前或离线安装可使用本地二进制文件：

```bash
sudo bash install.sh --update --binary /path/to/sshguard
```

安装脚本从 `v0.0.2` release 下载 `sshguard` 和 `checksums.txt`，校验 SHA-256 和二进制版本之后才替换程序。更新时会备份已有二进制、配置和服务单元；服务启动失败时尝试恢复。**只有发布实际标签 `v0.0.2` 并上传这两个资产后，远程下载才可用。**将 release 标题改为 v0.0.2 而继续使用旧标签 `main` 不会生成脚本所用的下载地址。

## 运行模式与认证日志源

| 模式 | 用途 | 安装要求 |
| --- | --- | --- |
| `socket` | 新安装默认模式，PAM 在 SSH 会话开启时发送事件 | `/etc/pam.d/sshd` 中的 `pam_exec.so` helper；脚本自动配置 |
| `log` | 兼容旧安装，保留认证方式、来源 IP 和端口 | 持续写入的 `auth.log` / `secure`，或可用的 systemd journal |

`SSHGUARD_AUTH_SOURCE=auto|file|journal` 控制认证日志源。`log` 模式默认 `auto`；`socket` 模式默认只使用 PAM，只有显式设置 `SSHGUARD_AUTH_SOURCE`，或启用了依赖认证日志的功能（失败告警、本地状态、退出通知、失败计数或新来源标记）时，才开启同一条日志源。

`auto` 的选择顺序：

1. 管理员配置的 `SSHGUARD_LOG_PATH` / `-log`；
2. `/var/log/auth.log`，其次 `/var/log/secure`；
3. 可用的 systemd journal（按 `sshd`、`sshd-session`、`sshd-auth` 程序名过滤）。

显式 `file` 且配置路径不可用时会明确报错，不会静默改写配置。`log` 模式没有任何日志源时以错误退出；`socket` 模式无法启动日志源时记录原因、继续使用 PAM 通知，并降级依赖日志的功能。运行中的日志源终止时，`socket` 模式回到 PAM 通知，`log` 模式记录错误并以非零状态退出，交给 systemd 重启。

日志源有效时，`OpenSSH Accepted` 行是每条 SSH 连接成功通知的唯一依据。Unix Socket 仍然接受 PAM 事件，但不会为同一次连接再发第二条成功通知，也不使用 IP + 用户 + 时间的近似匹配把密钥指纹补到 PAM 事件上。日志文件从当前末尾开始读取，journal 使用 `--lines=0`，不重放历史登录。

同一事件的重复日志行有短时、有界的去重保护；去重键包含事件类型、精确 PID、来源地址与端口、时间以及原始记录文本的固定长度摘要。重复投递通常在同一时刻成对出现，因此在很短的窗口内被抑制；不同时间或不同记录内容的密码提交不会被合并成一次。

## 认证失败告警

`SSHGUARD_FAILURE_ALERTS=off|aggregate|immediate`，升级后默认 `off`。

- `aggregate`：同一来源在窗口内达到阈值时发送一次。默认每个来源 `5` 分钟 `5` 次，可用 `SSHGUARD_FAILURE_WINDOW` 与 `SSHGUARD_FAILURE_THRESHOLD` 调整。
- `immediate`：每次失败都发送。

阈值通知包含最后一次可用的用户名、`IP:端口`、认证方式、时间、窗口失败次数和当前窗口内可用的账号列表。认证方式完全来自日志，不收集任何凭据。无效配置会明确报错，不会悄悄回退。

`SSHGUARD_ALERT_AFTER_FAILURES=true` 时，成功通知会附带同一账号/IP 在窗口内的失败次数。

成功通知会显示日志中可读的公钥指纹（如果存在），与该指纹是否已经见过无关。`SSHGUARD_ALERT_NOVELTY=true` 时，成功通知还会额外标记新的来源网段和新公钥指纹；首次观测值只作为基线。基线文件为状态目录中的 `authpolicy-baseline.json`，目录权限必须为私有。

OpenSSH 通常会先写 `Invalid user`，再写 `Failed password for invalid user`。程序会短暂保留需要推送的 `Invalid user` 通知，用紧随其后的配对行携带的具体认证方法补全后只发送一次；单独到达的通知到期后仍会发送，后续真实密码失败继续按策略计数。不会把只有 `Invalid user` 的事件标成密码失败，单次密码失败会明确显示为密码认证失败。

## 本地会话与历史

`SSHGUARD_LOCAL_STATE=true` 启用本机会话快照与历史，默认关闭。状态目录默认 `/var/lib/sshguard`，可用 `SSHGUARD_STATE_DIR` 指定；目录必须为私有（`0700`）。systemd 服务通过 `StateDirectory=sshguard` 和 `StateDirectoryMode=0700` 支持 `ProtectSystem=strict`。

启用后，守护进程观察 `accepted`、`failed`、`invalid_user`、`disconnect`，每 30 秒刷新一次活跃快照。查询是只读的，不需要 Telegram 凭据：

```bash
sudo SSHGUARD_LOCAL_STATE=true /opt/SSHGuard/sshguard -sessions
sudo SSHGUARD_LOCAL_STATE=true /opt/SSHGuard/sshguard -history -limit 100
```

`-limit` 控制历史返回的最大行数，默认 50。快照超过 90 秒未刷新会被视为过期，进程正常关闭后也不会再把旧快照当作活跃状态。守护进程重启后只观测新连接，不恢复重启前的活跃会话；历史文件会保留。无法与断开事件精确匹配的连接不会被跟踪。

`SSHGUARD_LOGOUT_MIN_DURATION` 为空时关闭退出通知；设置为正时长后，仅对精确匹配且连接时长达到该值的连接发送退出通知。启用退出通知会自动启用本地状态与认证日志采集。

支持的日志格式：传统 syslog `sshd[PID]`、Debian 13 的 `sshd-session[PID]` / `sshd-auth[PID]`，以及带 ISO 8601 时间戳的同类行。只解析 OpenSSH 服务端认证消息，原始日志行、密码和无关尾随文本不会进入通知或历史。

## 配置文件变更监控

`SSHGUARD_WATCH_PATHS` 是以逗号分隔的绝对路径或 glob。启用后，程序会在本地读取匹配文件的内容计算有界摘要（最多前 1 MiB）并比较元数据，以判断新增/修改/删除。通知消息只包含文件路径和变更类型，不会发送文件内容、摘要或权限信息。示例：

```bash
SSHGUARD_WATCH_PATHS=/etc/ssh/sshd_config,/etc/ssh/sshd_config.d/*.conf
```

服务单元默认 `ProtectHome=yes`。systemd 会把 `/home`、`/root` 和 `/run/user` 隐藏为空目录，`ReadOnlyPaths=` 无法把已经被隐藏的路径重新开放。要监控这些位置，需要把 `ProtectHome` 改为 `tmpfs`，并且只用 `BindReadOnlyPaths=` 绑定必须监控的目录，例如：

```ini
[Service]
ProtectHome=tmpfs
BindReadOnlyPaths=/root/.ssh
```

`ProtectHome=tmpfs` 用只读空 tmpfs 覆盖这些目录，`BindReadOnlyPaths` 再把指定路径以只读方式绑定进服务的 mount namespace。原因与完整语义见 systemd.exec 官方文档：<https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#ProtectHome=>

安装器不会自动添加此类读取权限。

## Fail2ban 观察

`SSHGUARD_FAIL2BAN=off|auto|file|journal`，默认 `off`。

- `auto`：`SSHGUARD_FAIL2BAN_LOG`（默认 `/var/log/fail2ban.log`）存在时使用文件，否则使用 journal，并按 `fail2ban.service` 过滤。
- `file` / `journal`：强制使用对应来源。

`SSHGUARD_FAIL2BAN_JAILS` 是允许的 jail 列表，逗号分隔，默认 `sshd`；匹配区分大小写。程序只观察封禁（Ban）与解封（Unban），从不执行命令或修改防火墙。日志不可读或组件不可用时只记录问题，SSH 主功能照常服务。共享 Bot 仅用于发送通知，不会作为命令接收器。

## 配置示例

```bash
SSHGUARD_TELEGRAM_TOKEN=...
SSHGUARD_TELEGRAM_CHAT_ID=...
SSHGUARD_MODE=socket
SSHGUARD_SOCKET_PATH=/run/sshguard.sock

# 认证日志与失败告警
SSHGUARD_AUTH_SOURCE=auto
SSHGUARD_FAILURE_ALERTS=aggregate
SSHGUARD_FAILURE_WINDOW=5m
SSHGUARD_FAILURE_THRESHOLD=5
SSHGUARD_ALERT_AFTER_FAILURES=true
SSHGUARD_ALERT_NOVELTY=true

# 本地会话、历史与退出通知
SSHGUARD_LOCAL_STATE=true
SSHGUARD_STATE_DIR=/var/lib/sshguard
SSHGUARD_LOGOUT_MIN_DURATION=1m

# 配置文件与 Fail2ban
SSHGUARD_WATCH_PATHS=/etc/ssh/sshd_config,/etc/ssh/sshd_config.d/*.conf
SSHGUARD_FAIL2BAN=auto
SSHGUARD_FAIL2BAN_LOG=/var/log/fail2ban.log
SSHGUARD_FAIL2BAN_JAILS=sshd
```

配置文件为 `/etc/sshguard/env`。可通过同名环境变量或对应的命令行参数覆盖；凭据变量为 `SSHGUARD_TELEGRAM_TOKEN` 和 `SSHGUARD_TELEGRAM_CHAT_ID`。

```bash
/opt/SSHGuard/sshguard -version
systemctl status sshguard
journalctl -u sshguard -f
```

## 通知行为与限制

所有通知复用同一个 Telegram `sendMessage` HTTP 路径。发往 Telegram 的日志字段、文件名和配置值会做 HTML 转义与长度限制；错误信息会去掉请求 URL 中的 Token，日志只保留诊断所需文字。

通知通过有界队列异步发送。Telegram 响应慢时不会阻塞 PAM helper、日志观察或其他本地组件；队列满时丢弃新消息并记录过载，关闭时先停止来源、再排空队列，避免向已关闭的通道发送。上线/下线消息与既有登录通知路径保持不变。

## 构建和发布 v0.0.2

使用 Go 1.27.3 构建 Linux amd64 静态文件：

```bash
mkdir -p dist/v0.0.2
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
  -ldflags='-s -w -X main.version=v0.0.2' -o dist/v0.0.2/sshguard .
(cd dist/v0.0.2 && sha256sum sshguard > checksums.txt)
```

将 `dist/v0.0.2/sshguard` 和 `dist/v0.0.2/checksums.txt` 作为 **`v0.0.2` 标签**的 release 资产发布。仓库现有 GitHub Actions 在推送 `v*` 标签时也会构建并附加同名资产；手动上传时请让校验和与所上传二进制来自同一次构建。

## 旧部署文件

- 已有安装目录：`/opt/SSHGuard/`
- 当前环境文件：`/etc/sshguard/env`（权限 `0600`）
- 旧版环境文件：`/etc/sshguard.env`，更新时迁移
- 服务单元：`/etc/systemd/system/sshguard.service`
- PAM helper：`/opt/SSHGuard/sshguard-pam-helper`
- 本地状态（启用时）：`/var/lib/sshguard`，由 systemd `StateDirectory` 创建

旧变量 `SSHGUARD_TOKEN`、`SSHGUARD_CHAT_ID`、`SSHGUARD_LOG` 会在迁移时转换；`SSHGUARD_ALIAS` 与原有运行模式保留。

## 开源协议

MIT
