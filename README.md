# BIT Login

睡前让实验室服务器下个 80 GB 的数据集，第二天一看，只有 4 KB。

北理工的压缩算法已经这么先进了？

哦，下的是校园网登录页面。

于是有了这个给北理工校园网写的 Rust 命令行工具。能登录、查剩余流量，支持多账号轮询，掉线了还能自己登回去。**服务器可以自己上网了，我可以回宿舍了。**

## 先把网连上

去 [Releases](https://github.com/Alanxtl/BIT-login/releases) 下载 `bit-login-linux-x86_64.tar.gz`。不用装 Rust。服务器已经断网了？用电脑下好再传过去，别为难它。

Windows x86_64 用户下载 `bit-login-windows-x86_64.zip`，解压后在 PowerShell 中运行 `.\bit-login.exe init-config`，后续命令把 `./bit-login` 换成 `.\bit-login.exe` 即可。

下面以 Linux x86_64 为例。在压缩包所在目录打开 Bash，解压后就能登录。

```bash
mkdir -p bit-login-linux
tar -xzf bit-login-linux-x86_64.tar.gz -C bit-login-linux
cd bit-login-linux

./bit-login init-config
```

打开 `~/.config/srun-login/config.toml`，取消 `[accounts.A]` 及其下方两行的注释，填好自己的学号和密码。

```toml
[accounts.A]
username = '你的学号'
password = '你的密码'
```

密码是明文，别把填好的配置传到仓库。Linux 下 `init-config` 会把权限设为 0600。

```bash
./bit-login login
./bit-login check
```

看到下面这行就说明认证成功了。剩余流量仅供展示，具体还剩多少，取决于你这个月下了几个数据集。

```text
online: 学号 @ 10.1.2.3 @ 学生套餐 @ 剩余流量 295.33 GiB @ 剩余时长 不限时
```

## 我去上课了，掉线怎么办？

在刚才的终端里跑这一条就行。

```bash
./bit-login keepalive
```

单账号默认每 5 分钟查一次，确认掉线才重登。登录失败就歇 30 分钟，给你留点时间想想是不是刚改过统一身份认证密码。

关掉终端也想让它继续干活？看 [systemd 部署说明](deploy/README.md)。定时器每次调用 `./bit-login ensure` 检查一次，和 `keepalive` 二选一就够了。

## 还有几个用得上的命令

```bash
./bit-login check        # 看看网还在不在，顺便看看流量还在不在
./bit-login logout       # 主动下线，记得先停保活
./bit-login validate     # 检查配置，拼错字段不用等到半夜才发现
```

想改认证地址、检查间隔或冷却时间，照着[配置模板](config.example.toml)改就行。

## 多账号自动切换

实验室三个人，服务器下了三个数据集。月底一看，怎么只有我被限速了？

模板默认开启多账号调度。**只启用一个账号时自动按单账号保活**，即使高速流量用完也能重登。添加并启用第二个账号后才会轮登查余额和切换。

每人留一份给自己用，再给服务器设个月预算。只添加本人授权、学校允许用于服务器且有空余设备名额的账号。个人配置在 `~/.config/srun-login/config.toml`，[systemd 部署](deploy/README.md)使用 `/etc/campus-login/config.toml`。修改已有配置段，别重复写两次 `[scheduler]`。

```toml
[accounts.A]
username = '学号A'
password = '密码A'
reserve = 180
server_cap = 40

[accounts.B]
username = '学号B'
password = '密码B'
reserve = 150
server_cap = 60

[scheduler]
auto_switch = true
quota_gib = 300
buffer = 5
max_age_secs = 86400
# interface = "eno1"
```

A 给自己留 180 GiB，服务器月预算 40 GiB。快到保护线时，程序会优先选择可用预算最多的账号。全员到线时保留当前连接，可能动用个人预留。将某个账号的 `enabled` 设为 `false` 可停用它。

门户未返回余额时，程序用套餐额度减去已用量估算。Linux 按网卡接收流量记账，可能包含内网流量。多网卡时请指定校园网 `interface`。

## 怎么查余额

| 命令 | 会不会切号 |
|---|---|
| `./bit-login check` | 只查当前连接 |
| `./bit-login plan` | 更新当前账号，按其他账号的缓存预演，不切号 |
| `./bit-login refresh` | 逐个登录查询，最后尝试恢复原连接。原来离线就回到离线 |
| `./bit-login ensure` | 刷新当前账号和缺少数据或到期的账号，执行调度 |
| `./bit-login keepalive` | 默认每 5 分钟执行一次 ensure |

Linux 下，`sudo bit-login validate` 优先检查 `/etc/campus-login/config.toml`，显示实际路径、账号总数和启用数量。普通用户优先用个人配置。`-c` 指定的路径始终优先。`bit-login check` 无需读取受保护的密码文件也能检查默认门户。

**轮登会短暂断网，SSH 也可能掉线。** 首次运行和缓存到期时会轮登查询，缓存默认有效 24 小时。

## 遇到 hold: unmanaged session 怎么办？

服务器当前登录的账号不在配置里，默认保留连接。需要接管自己有权管理的服务器会话时，可以先预演。这里的 A 是配置中的目标别名。

```bash
sudo bit-login takeover --from 当前在线学号 --to A
```

`takeover` 默认只预演，追加 `--force` 才会切到目标账号。普通 `sudo bit-login refresh` 遇到未配置的账号会保持连接并提示原因。

**强制刷新会断开当前连接，程序没有原账号的凭据可供回滚。** 目标登录失败可能导致 SSH 无法重连，请在本地控制台或有独立管理通道时操作。

```bash
sudo bit-login refresh --force --from 当前在线学号 --to A
```

程序复核当前学号和 IP 后，先接管到 A，再轮登查询其他已启用账号，最后尝试回到 A。省略 `--from` 时以首次查询到的学号为准，省略 `--to` 时按别名字典序选第一个已启用且不在冷却期的账号。强制选项只对本次命令有效，定时任务始终保留未纳管会话。

## 致谢

感谢 [SpadgerBoy](https://github.com/SpadgerBoy/BIT-srun-login-script)、[coffeehat](https://github.com/coffeehat/BIT-srun-login-script) 和 [AdamXuD](https://github.com/AdamXuD/Sztu-srun-login-script) 的校园网登录脚本。
