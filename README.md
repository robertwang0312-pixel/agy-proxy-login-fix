# Running Antigravity CLI (`agy`) behind a mandatory HTTP proxy

A workaround for `agy login` timing out in environments where **direct egress
is blocked and all traffic must go through an HTTP proxy** (sandboxed VMs,
corporate networks, some cloud dev environments).

Verified with `agy` 1.6.6 on Linux (login + headless `agy -p` task both work).

## Problem

```console
$ agy login --no-browser
# ... paste authorization code ...
Error: Post "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist": context deadline exceeded
```

`curl` through the same proxy reaches the endpoint fine (401 without
credentials), so the network path exists — `agy` just doesn't use it.

## Root cause

Three things stack up:

1. **Some `agy` connections ignore `HTTPS_PROXY`.** The eligibility/model
   transports dial Google endpoints directly (see
   [antigravity-cli#875](https://github.com/google-antigravity/antigravity-cli/issues/875)).
   In our sandbox it was worse: the platform intercepts every direct TCP
   connect at the syscall layer and rewrites the destination to the egress
   proxy. `agy`, not speaking proxy protocol, sends a raw TLS ClientHello to
   the proxy, which waits for `CONNECT` — both sides wait, then timeout.
2. **DNS over TCP pipelines A+AAAA queries on one connection.** With
   `options use-vc` in `resolv.conf`, glibc/Go send both queries pipelined.
   Any naive local DNS forwarder that reads one query per connection drops
   the second one, and the resolver stalls until timeout. This bit our first
   version of this workaround: single A lookups worked, `agy` login didn't.
3. **`agy`'s TLS ClientHello is ~1.9 KB** (post-quantum key shares), larger
   than one TCP segment at TUN MTU. A transparent SNI proxy that does a
   single `MSG_PEEK` sees a truncated hello, fails SNI parsing, and drops
   the connection. `curl`'s ~0.5 KB hello fits in one segment, so naive
   tests pass while `agy` fails.

## Solution

Give `agy` a fake "direct connection" inside an isolated network namespace,
and transparently proxy everything at the network layer:

```
unshare -rnm  (user + net + mount namespace, no root / CAP_NET_ADMIN needed)
└─ agy  (proxy env vars unset — believes it is direct)
   └─ default route → sing-box TUN (gVisor stack)
        └─ all TCP redirected to 127.0.0.1:3129  (sni_proxy.py)
             ├─ reads the FULL first TLS record, parses SNI (or HTTP Host)
             └─ CONNECT <host>:443 via 127.0.0.1:3128
                  └─ socat → Unix socket → host → your real HTTP proxy
   DNS: 127.0.0.1:53 (dns_forwarder.py)
        ├─ UDP + TCP, serves pipelined queries until client closes
        ├─ AAAA → empty NOERROR (force IPv4)
        └─ A → DNS-over-HTTPS (dns.google) through the proxy
```

The Unix-socket bridge matters: the namespace has no route to the real
proxy, but the filesystem is shared, so `socat` on the host forwards the
socket to `proxy-host:port`.

## Usage

Requirements: Linux with unprivileged user namespaces, `sing-box`, `socat`,
`python3`, `iproute2`, and `agy` on `PATH`.

```bash
cd scripts
chmod +x run-agy.sh
export HTTPS_PROXY=http://user:pass@proxy-host:3128   # your proxy
./run-agy.sh --test            # connectivity check (401/404 = reachable)
./run-agy.sh login --no-browser
./run-agy.sh -p "Reply with exactly: OK"
```

Notes:

- Proxy credentials are read from `HTTPS_PROXY` at each run and written only
  to the local `sing-box.json` (mode 600). Nothing is printed. This also
  handles proxies that rotate credentials.
- `SINGBOX=/path/to/sing-box` if it isn't on `PATH`.
- Logs land next to the scripts: `dns.log`, `sni.log`, `sing-box.log` —
  every DNS query and CONNECT is recorded, which is how the two bugs above
  were found.
- The host network is untouched: no routes, iptables rules, or daemons are
  left behind; bridge processes die with each run.

## Limitations

- Linux only (user namespaces + TUN).
- Needs unprivileged user namespaces enabled
  (`kernel.unprivileged_userns_clone=1` on some distros).
- IPv4 only by design (AAAA suppressed).
- This is a workaround, not a fix: the real fix is `agy` honoring
  `HTTPS_PROXY` on all transports.

## Verification (agy 1.6.6)

Inside the namespace, no proxy env vars, direct TLS:

| Endpoint | Result |
|---|---|
| `daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist` | 401 (reachable) |
| `www.googleapis.com/oauth2/v2/userinfo` | 401 |
| `oauth2.googleapis.com/token` | 404 |
| `agy login --no-browser` | signed in successfully |
| `agy -p "Reply with exactly: ANTIGRAVITY_OK"` | `ANTIGRAVITY_OK` |
| `agy usage` | quota reported correctly |

---

## 中文摘要

适用场景：直连被拦、必须走 HTTP 代理的环境（沙箱 VM、企业网络等），
`agy login` 卡在 `loadCodeAssist: context deadline exceeded`。

根因三层叠加：① agy 部分连接不读 `HTTPS_PROXY`、硬直连（沙箱还会把直连
改写到代理地址，agy 发裸 TLS 握手、代理等 CONNECT，双双超时）；
② DNS 走 TCP 时 A+AAAA 查询流水线共用一条连接，简易转发器读一个就关连接会
丢掉第二个查询，解析器等到超时；③ agy 的 TLS ClientHello 约 1.9KB（后量子
密钥份额）必然分片，只 peek 一次的 SNI 代理会看到截断的握手而断开。

解法：`unshare` 隔离命名空间 + sing-box TUN 接管默认路由 + SNI 透明代理
（读满完整首个 TLS 记录再解析）+ DNS 转发器（TCP 循环服务流水线查询、
AAAA 返回空强制 IPv4、DoH 经代理）+ Unix socket 桥把流量送回宿主的真实
代理。用法见上文 Usage；仅 Linux，需用户命名空间权限。
