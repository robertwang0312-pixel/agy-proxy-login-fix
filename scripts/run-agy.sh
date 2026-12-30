#!/bin/bash
# Run agy (Antigravity CLI) inside a user+net namespace where a sing-box TUN
# transparently proxies all traffic through your HTTP proxy, for environments
# where direct egress is blocked and agy ignores HTTPS_PROXY for some calls.
#
# Usage:
#   HTTPS_PROXY=http://user:pass@proxy-host:3128 ./run-agy.sh login --no-browser
#   ./run-agy.sh [agy args...]
#   ./run-agy.sh --test        # connectivity check against Google endpoints
#   ./run-agy.sh --cmd <cmd>   # run any command inside the namespace
#
# Requirements: Linux, unshare with user namespaces, sing-box, socat, python3,
# iproute2. Set SINGBOX=/path/to/sing-box if it is not on PATH.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
SOCK="$DIR/proxy.sock"
CONFIG="$DIR/sing-box.json"
SINGBOX="${SINGBOX:-sing-box}"
export AGY_PROXY_CONFIG="$CONFIG"

if [ "${AGY_INSIDE:-}" != "1" ]; then
  # Parse the proxy from the environment; credentials are only written to the
  # local config file (mode 600), never printed.
  PROXY_HOSTPORT="$(python3 - <<'PYEOF'
import os, urllib.parse, json, sys
raw = os.environ.get('HTTPS_PROXY') or os.environ.get('https_proxy') or ''
u = urllib.parse.urlparse(raw)
if not u.hostname:
    sys.exit('Set HTTPS_PROXY=http://[user:pass@]proxy-host:port first')
cfg_path = os.environ['AGY_PROXY_CONFIG']
if os.path.exists(cfg_path):
    cfg = json.load(open(cfg_path))
else:
    cfg = json.load(open(os.path.join(os.path.dirname(cfg_path), 'sing-box.template.json')))
cfg['outbounds'][0]['username'] = u.username or ''
cfg['outbounds'][0]['password'] = u.password or ''
json.dump(cfg, open(cfg_path, 'w'), indent=1)
os.chmod(cfg_path, 0o600)
print(f"{u.hostname}:{u.port or 3128}")
PYEOF
)" || exit 1
  if ! pgrep -f "UNIX-LISTEN:$SOCK" >/dev/null 2>&1; then
    rm -f "$SOCK"
    # Bridge: the namespace has no route to the real proxy, so expose it
    # through a Unix socket (filesystem is shared with the host).
    nohup socat "UNIX-LISTEN:$SOCK,fork,mode=600" "TCP:$PROXY_HOSTPORT" >/dev/null 2>&1 &
    sleep 0.5
  fi
  AGY_INSIDE=1 exec unshare -rnm "$0" "$@"
fi

# --- inside namespace ---
printf 'nameserver 127.0.0.1\noptions use-vc timeout:5 attempts:2\n' > "$DIR/resolv.conf"
mount --bind "$DIR/resolv.conf" /etc/resolv.conf
ip link set lo up
ip link add veth0 type veth peer name veth1 2>/dev/null
ip addr add 10.99.0.1/30 dev veth0 2>/dev/null
ip link set veth0 up; ip link set veth1 up
ip route add default via 10.99.0.2 dev veth0 2>/dev/null
# Local end of the proxy bridge: 127.0.0.1:3128 -> Unix socket -> real proxy.
socat TCP-LISTEN:3128,bind=127.0.0.1,reuseaddr,fork "UNIX-CONNECT:$SOCK" >/dev/null 2>&1 &
python3 "$DIR/dns_forwarder.py" >"$DIR/dns.log" 2>&1 &
python3 "$DIR/sni_proxy.py" >"$DIR/sni.log" 2>&1 &
"$SINGBOX" run -c "$CONFIG" >"$DIR/sing-box.log" 2>&1 &
SB=$!
for i in $(seq 1 50); do ip route | grep -q 172.19 && break; sleep 0.2; done
ip addr add 172.19.0.2/30 dev tun0 2>/dev/null
ip route replace default dev tun0 src 172.19.0.2 2>/dev/null
sleep 1
# agy must believe it has a direct connection; the TUN does the proxying.
unset https_proxy http_proxy HTTPS_PROXY HTTP_PROXY all_proxy ALL_PROXY
cleanup() { kill $SB 2>/dev/null; pkill -P $$ 2>/dev/null; }
if [ "${1:-}" = "--test" ]; then
  python3 - <<'PYEOF'
import socket, ssl, time
for host, path, method in [
    ('daily-cloudcode-pa.googleapis.com', '/v1internal:loadCodeAssist', 'POST'),
    ('www.googleapis.com', '/oauth2/v2/userinfo', 'GET'),
    ('oauth2.googleapis.com', '/token', 'GET')]:
    t = time.time()
    try:
        ip = socket.gethostbyname(host)
        raw = socket.create_connection((ip, 443), timeout=15)
        ss = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        body = b'{}' if method == 'POST' else b''
        ss.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
                   f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
                   f"Connection: close\r\n\r\n".encode() + body)
        resp = ss.recv(200).split(b'\r\n')[0].decode()
        print(host, ip, resp, f"{time.time()-t:.2f}s")  # 401/404 = reachable
    except Exception as e:
        print(host, 'FAIL', e, f"{time.time()-t:.2f}s")
PYEOF
  cleanup; exit 0
fi
if [ "${1:-}" = "--cmd" ]; then shift; "$@"; RC=$?; cleanup; exit $RC; fi
agy "$@"; RC=$?; cleanup; exit $RC
