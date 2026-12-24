# 部署

`p2plink serve` 一个进程同时提供三样东西：信令（UDP）、无状态中继（UDP）、STUN
（UDP），外加一个只监听回环的 HTTP 状态页。没有数据库、没有持久化状态，重启即恢复。

## 1. 端口

| 用途 | 协议 | 默认端口 | 是否必须公网可达 |
| --- | --- | --- | --- |
| 信令 | UDP | 7788 | 是 |
| 中继 | UDP | 7789 | 是 |
| STUN | UDP | 7787 | 是 |
| 状态页 | HTTP | 7790（127.0.0.1） | 否 |

三个 UDP 端口都只承载加密 / 签名内容：信令有 HMAC，媒体有 AES-GCM，中继只转发
不透明字节。中继仍然是开放转发器（任何知道 secret 派生标签的人都能注册），所以
生产环境请把 `-secret-file` 放在 0600 权限下，并按需在防火墙层限制来源。

> 注意：如果机器上已经有 coturn 之类的服务占用 3478，不要复用它的端口，本服务
> 需要独立的三个端口。部署前用 `ss -lunp | grep -E '7787|7788|7789'` 确认无冲突。

## 2. 编译与安装

在开发机上交叉编译（以 OCI 的 Ampere A1 / arm64 为例）：

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w -X main.version=$(git describe --tags --always)" \
  -o dist/p2plink-linux-arm64 ./cmd/p2plink
```

拷到服务器：

```sh
scp dist/p2plink-linux-arm64 oci:/tmp/p2plink
ssh oci 'sudo install -m 0755 /tmp/p2plink /usr/local/bin/p2plink && rm /tmp/p2plink'
```

## 3. 密钥

服务以专用系统用户 `p2plink` 运行，密钥文件对该用户组可读、对其他用户不可读：

```sh
ssh oci 'sudo useradd --system --no-create-home --shell /usr/sbin/nologin p2plink 2>/dev/null || true
         sudo install -d -m 0750 /etc/p2plink
         sudo test -s /etc/p2plink/secret || openssl rand -hex 32 | sudo tee /etc/p2plink/secret >/dev/null
         sudo chgrp p2plink /etc/p2plink /etc/p2plink/secret
         sudo chmod 0750 /etc/p2plink
         sudo chmod 0640 /etc/p2plink/secret'
```

取出来分发给客户端：

```sh
ssh oci 'sudo cat /etc/p2plink/secret'
```

同一个 secret 要分发到所有客户端。它同时用于信令签名和派生会话密钥，泄露等于
把信令和中继都交出去。

## 4. systemd

```ini
[Unit]
Description=p2plink rendezvous (signal + relay + stun)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=p2plink
Group=p2plink
ExecStart=/usr/local/bin/p2plink serve \
  -signal :7788 -relay :7789 -stun :7787 \
  -status 127.0.0.1:7790 -secret-file /etc/p2plink/secret
Restart=always
RestartSec=2
# 只需要绑定 UDP 端口和读密钥文件
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/etc/p2plink
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

安装：

```sh
ssh oci 'sudo install -m 0644 /tmp/p2plink.service /etc/systemd/system/p2plink.service && \
  sudo systemctl daemon-reload && sudo systemctl enable --now p2plink'
```

## 5. 防火墙

主机层（Ubuntu 的 nftables/iptables），最后一条通常是 `reject`：

```sh
ssh oci 'sudo iptables -I INPUT -p udp --dport 7787 -j ACCEPT
         sudo iptables -I INPUT -p udp --dport 7788 -j ACCEPT
         sudo iptables -I INPUT -p udp --dport 7789 -j ACCEPT'
```

**云厂商的入站规则必须单独放行**，这一步在实例内部改不了。OCI 上在
`VCN → Security Lists（或 NSG）→ Add Ingress Rule` 里加一条：

```
Stateless: No
Source:    0.0.0.0/0
Protocol:  UDP
Dest Port: 7787-7789
```

验证方法（在另一台机器上）：

```sh
./p2plink probe -stun <server-public-ip>:7787
```

能返回映射地址即为放通。若失败，先在服务器上执行
`sudo iptables -S INPUT | grep 778` 确认主机层已放行，再用
`sudo nft list ruleset | grep -E '7787|7788|7789'` 看 nftables 计数器是否递增：
计数器不动就是云侧没放行，计数器在涨但仍无响应就是服务侧问题。

## 6. 验收

```sh
ssh oci 'curl -s 127.0.0.1:7790/status'
ssh oci 'systemctl status p2plink --no-pager'
```

本机另一台机器上验证连通性与 NAT 画像：

```sh
./p2plink probe -stun <server>:7787
./p2plink connect -id a -peer b -signal <server>:7788 -relay <server>:7789 \
  -stun <server>:7787 -secret-file ./secret
```

预期：1 秒内出现 `state=CONNECTED_DIRECT`（同网段为 `tier=lan`），`recov=0`，
`tx`/`rx` 同步增长。

## 7. 升级与回滚

单文件二进制，无状态：

```sh
ssh oci 'sudo systemctl stop p2plink'
scp dist/p2plink-linux-arm64 oci:/tmp/p2plink
ssh oci 'sudo install -m 0755 /tmp/p2plink /usr/local/bin/p2plink && sudo systemctl start p2plink'
```

回滚就是换回上一个二进制。升级期间已建立的直连会话不受影响（不经过服务器），
依赖中继的会话会在下一次注册时恢复。
