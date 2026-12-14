# 让服务器自己上网

在 Linux 发布包的解压目录里操作。**只编辑一个文件**，即 `/etc/campus-login/config.toml`。

## 1. 安装

```bash
sudo install -m 0755 ./bit-login /usr/local/bin/bit-login
sudo install -d -m 0700 /etc/campus-login
sudo install -m 0600 deploy/config.toml /etc/campus-login/config.toml
sudoedit /etc/campus-login/config.toml
```

首次安装才复制模板。填写 A 的账号密码即可使用单账号保活。需要[多账号自动切换](../README.md#多账号自动切换)时，取消 B 段的注释并填好凭据即可。调度默认开启，只启用一个账号时不会轮登。只添加获准用于服务器且允许占用会话的账号。

## 2. 检查配置和当前连接

```bash
sudo bit-login validate
sudo bit-login check
```

使用 `sudo` 时优先读取系统配置，`validate` 会列出实际路径和账号数量。遇到 `hold: unmanaged session` 表示当前账号不在配置中，程序会保留连接。

多账号模式首次运行会依次登录候选账号查余额，**可能中断 SSH**。建议在本地控制台或独立管理网络上首次启动。只想看当前状态就用 `check`。

## 3. 开机自动登录

```bash
sudo install -m 0644 deploy/campus-login.service deploy/campus-login.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now campus-login.timer
systemctl list-timers campus-login.timer
sudo journalctl -u campus-login.service -n 20 --no-pager
```

[定时器](campus-login.timer)在开机 20 秒后启动，每 5 分钟调用[服务](campus-login.service)。每次都会重新读取配置。程序自动在 `/var/lib/bit-login/` 保存本月用量、余额和冷却记录，删除该目录会丢失记账数据。

要暂停定时检查，运行 `sudo systemctl disable --now campus-login.timer`。
