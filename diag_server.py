#!/usr/bin/env python3
"""Tiny health + diagnostic HTTP server for the Back4app TraffMonetizer container.

Endpoints:
  GET /          -> 200 full diagnostic dump
  GET /diag      -> 200 full diagnostic dump (alias)
  GET /tcp-test  -> 200 just the TCP reachability result (live retest)
  GET /socks-test-> 200 just the SOCKS5 handshake result (live retest)
  GET /cli-target-> 200 cli observed outbound destinations over a short
                      window (used to discover what to intercept when forcing
                      traffic through a userland proxy in a no-NET_ADMIN
                      container). The previous single-snapshot version only
                      caught a Back4app edge proxy inbound (172.17.0.1:<port>)
                      and never caught the cli's outbound. This version samples
                      tcp/tcp6/udp/udp6 every 1s for 8s, resolves each remote
                      IP to a hostname, and only lists destinations that are
                      public IPs -- so the Back4app edge proxy is filtered out.
                      Also reports per-second SYN_SENT vs ESTABLISHED counts
                      so we can tell if cli even completes a TCP handshake.
"""
import http.server
import os
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time

HEALTH_PORT = int(os.environ.get("HEALTH_PORT", "8080"))
TM_PROXY = os.environ.get("TM_PROXY", "") or ""


def _parse_proxy(url: str):
    """Returns (scheme, user, pwd, host, port) parsed from a proxy URL.
    e.g. socks5://user:pass@host:10800 -> ('socks5','user','pass','host',10800)
    Uses urlparse so we don't have to maintain a brittle regex (and so the
    scheme can contain digits, e.g. 'socks5')."""
    if not url:
        return ("", "", "", "", 0)
    try:
        from urllib.parse import urlparse
        u = urlparse(url)
    except Exception:
        return ("", "", "", "", 0)
    scheme = (u.scheme or "").lower()
    host = u.hostname or ""
    port = u.port or 0
    user = u.username or ""
    pwd = u.password or ""
    if not scheme or not host or not port:
        return ("", "", "", "", 0)
    return (scheme, user, pwd, host, port)


PSCHEME, PUSER, PPWD, PHOST, PPORT = _parse_proxy(TM_PROXY)


def _resolve(host: str) -> str:
    if not host:
        return "<no-host>"
    try:
        return socket.gethostbyname(host)
    except Exception as e:  # pragma: no cover
        return f"<resolve-error: {e}>"


PIP = _resolve(PHOST)


def _tcp_test(host: str, port: int, timeout: float = 6.0) -> str:
    if not host or not port:
        return "skipped (no host/port parsed from TM_PROXY)"
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout) as _s:
            return f"OK ({host}:{port} reachable, RTT {(time.time() - t0) * 1000:.0f}ms)"
    except Exception as e:
        return f"FAIL ({type(e).__name__}: {e})"


PROXY_TCP = _tcp_test(PHOST, PPORT)


def _socks_connect(host: str, port: int, user: str = "", pwd: str = "",
                   target_host: str = "1.1.1.1", target_port: int = 443,
                   timeout: float = 8.0) -> str:
    """Full SOCKS5 handshake incl. optional USER/PASS auth, then CONNECT to a
    target. Validates the proxy truly works end-to-end from the container."""
    if not host or not port:
        return "skipped"
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        # greeting: SOCKS5, methods = [no-auth(0), user/pass(2) if creds]
        methods = b"\x00"
        if user:
            methods = b"\x00\x02"
        s.sendall(b"\x05" + bytes([len(methods)]) + methods)
        greet = s.recv(2)
        if len(greet) < 2:
            return f"FAIL (short greeting: {greet!r})"
        ver, meth = greet[0], greet[1]
        if ver != 0x05:
            return f"FAIL (not SOCKS5; reply ver={ver} method={meth})"
        if meth == 0x02:
            if not user:
                return "FAIL (server wants USER/PASS but none supplied)"
            ub = user.encode(); pb = pwd.encode()
            s.sendall(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
            ar = s.recv(2)
            if len(ar) < 2 or ar[0] != 0x01 or ar[1] != 0x00:
                return f"FAIL (USER/PASS auth rejected: {ar!r})"
        elif meth == 0xFF:
            return "FAIL (SOCKS5: no acceptable method)"
        # CONNECT request to target
        try:
            tip = socket.inet_aton(target_host)
            atyp = 0x01
        except Exception:
            tip = socket.inet_pton(socket.AF_INET6, target_host)
            atyp = 0x04
        s.sendall(b"\x05\x01\x00" + bytes([atyp]) + tip + target_port.to_bytes(2, "big"))
        resp = s.recv(10)
        if len(resp) < 2:
            return f"FAIL (short connect reply: {resp!r})"
        if resp[1] != 0x00:
            return f"FAIL (CONNECT rejected, rep={resp[1]})"
        return f"OK (SOCKS5 CONNECT {target_host}:{target_port} succeeded via {host}:{port})"
    except Exception as e:
        return f"FAIL ({type(e).__name__}: {e})"


PROXY_SOCKS = _socks_connect(PHOST, PPORT, PUSER, PPWD)


def _socks_live(host, port, user, pwd):
    return _socks_connect(host, port, user, pwd)


def _decode_hex_ip(h: str) -> str:
    try:
        ip_bytes = bytes.fromhex(h)
    except ValueError:
        return ""
    if len(ip_bytes) == 4:
        return ".".join(str(b) for b in reversed(ip_bytes))
    if len(ip_bytes) == 16:
        try:
            return socket.inet_ntop(socket.AF_INET6, ip_bytes)
        except Exception:
            return ""
    return ""


def _decode_hex_port(p: str) -> int:
    try:
        return int(p, 16)
    except ValueError:
        return 0


def _parse_proc_net_line(line: str):
    """Return (local_ip, local_port, remote_ip, remote_port, state, inode) or None."""
    parts = line.split()
    if len(parts) < 10:
        return None
    try:
        lh, lp = parts[1].split(":")
        rh, rp = parts[2].split(":")
    except ValueError:
        return None
    return (
        _decode_hex_ip(lh), _decode_hex_port(lp),
        _decode_hex_ip(rh), _decode_hex_port(rp),
        parts[3],  # state
        parts[9],  # inode
    )


# State names from include/net/tcp_states.h / RFC 793
_TCP_STATE_NAMES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


def _is_loopback_ip(ip: str) -> bool:
    if not ip:
        return True
    if ip.startswith("127."):
        return True
    if ip == "::1":
        return True
    if ip.startswith("fe80:"):
        return True  # link-local
    return False


def _is_public_ip(ip: str) -> bool:
    if not ip or _is_loopback_ip(ip):
        return False
    # 172.17.0.0/16 is Docker's default bridge network. Anything on that
    # subnet in this container is either the gateway (172.17.0.1, Back4app's
    # edge proxy source) or our own outbound to the host. Not cli.
    if ip.startswith("172.17.") or ip.startswith("172.18.") or ip.startswith("172.19."):
        return False
    if ip.startswith("10.") or ip.startswith("192.168."):
        return False
    return True


def _resolve_ptr(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def _scan_once():
    """Return dict[kind] -> list of (state, remote_ip, remote_port, inode)
    scanning tcp/tcp6/udp/udp6 once. Filters out loopback and Docker bridge
    addresses. Returns the raw remote ip:port pairs so we can see exactly
    what cli reached."""
    found = []
    for fname in ("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(fname) as f:
                lines = f.readlines()
        except FileNotFoundError:
            continue
        for line in lines[1:]:
            parsed = _parse_proc_net_line(line)
            if parsed is None:
                continue
            lip, lport, rip, rport, state, inode = parsed
            if _is_public_ip(rip):
                found.append((fname.split("/")[-1], state, rip, rport, inode, lport))
    return found


def _inode_to_pid(inode: str):
    """Walk /proc/*/fd looking for socket:[inode]. Return (pid, cmdline)
    or (None, '') if not found."""
    if not inode or not inode.isdigit():
        return (None, "")
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            fd_dir = f"/proc/{entry}/fd"
            try:
                names = os.listdir(fd_dir)
            except (PermissionError, FileNotFoundError, NotADirectoryError):
                continue
            for name in names:
                try:
                    tgt = os.readlink(f"{fd_dir}/{name}")
                except OSError:
                    continue
                if tgt == f"socket:[{inode}]":
                    try:
                        with open(f"/proc/{entry}/cmdline", "rb") as cf:
                            cmdline = cf.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
                    except (PermissionError, FileNotFoundError):
                        cmdline = ""
                    return (entry, cmdline)
    except Exception:
        pass
    return (None, "")


def _cli_target(token: str, duration: float = 8.0, sample_interval: float = 1.0) -> str:
    """Run cli briefly and report its actual outbound destinations.
    The TraffMonetizer client is a static musl binary that ignores
    HTTPS_PROXY, so to force it through a userland SOCKS5 (gost) we
    first need to know what host:port it dials. This:
      - starts cli in a subprocess (NOT exec'd as PID 1; we don't want to
        kill the long-running daemon already running as PID 1 in production
        -- we just want to observe its sockets, which we get via /proc/net
        anyway),
      - but since the long-running cli is what we care about, we ALSO
        poll /proc/net/* while waiting -- that way we observe the
        production cli's traffic too,
      - samples tcp/tcp6/udp/udp6 every 1s for `duration` seconds,
      - filters out loopback + Docker bridge addresses so only true
        public destinations remain,
      - returns the unique (state, ip:port) pairs seen across the window
        plus their hostnames (when reverse-DNS works).
    """
    bin_path = "/usr/local/bin/cli"
    cli_exists = os.path.exists(bin_path)

    # Start a short-lived cli copy purely so /proc gets populated with its
    # sockets even if PID 1 cli has somehow wedged. Either way we ALSO
    # capture whatever PID 1 is doing -- that's the real data.
    proc = None
    if cli_exists and token:
        try:
            proc = subprocess.Popen(
                [bin_path, "start", "accept", "--token", token],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception as e:
            proc = None

    samples = []
    pub = {}  # key=(kind, state, ip, port) -> dict with hostname, first_seen, last_seen
    time_start = time.time()
    next_sample = time_start
    end_at = time_start + duration
    sec = 0
    while time.time() < end_at:
        if time.time() >= next_sample:
            sec += 1
            for kind, state, rip, rport, inode, lport in _scan_once():
                if rip == "" or rport == 0:
                    continue
                key = (kind, state, rip, rport)
                rec = pub.get(key)
                if rec is None:
                    rec = {
                        "kind": kind,
                        "state": state,
                        "ip": rip,
                        "port": rport,
                        "inode": inode,
                        "first": sec,
                        "last": sec,
                        "pid": "",
                        "cmd": "",
                        "hostname": "",
                    }
                    pub[key] = rec
                else:
                    rec["last"] = sec
            next_sample = time.time() + sample_interval
        time.sleep(min(0.1, end_at - time.time()))

    if proc is not None:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    if not pub:
        return (f"no PUBLIC (non-loopback, non-bridge) destinations seen across "
                f"tcp/tcp6/udp/udp6 during {duration:.0f}s of observation. "
                f"cli's traffic never reached a public IP -- it may be looped "
                f"inside the container or rejected before leaving the bridge.")

    # Resolve hostnames + pid/cmd for the unique destinations. Limit so we
    # don't spend the response budget on PTR lookups.
    for key, rec in list(pub.items())[:20]:
        rec["hostname"] = _resolve_ptr(rec["ip"])
        pid, cmd = _inode_to_pid(rec["inode"])
        rec["pid"] = pid or ""
        rec["cmd"] = (cmd[:80] + "...") if cmd and len(cmd) > 80 else cmd

    lines = [f"sampled tcp/tcp6/udp/udp6 every 1s for {duration:.0f}s ({len(pub)} unique public remote endpoint(s)):"]
    # Stable order: TCP first, UDP second; within each, ESTABLISHED before SYN_SENT.
    state_order = {"ESTABLISHED": 0, "SYN_SENT": 1}
    sorted_keys = sorted(
        pub.keys(),
        key=lambda k: (0 if k[0].startswith("tcp") else 1, state_order.get(_TCP_STATE_NAMES.get(k[1], k[1]), 9), k[2], k[3]),
    )
    for key in sorted_keys:
        rec = pub[key]
        state_name = _TCP_STATE_NAMES.get(rec["state"], rec["state"])
        seen = f"seen sec {rec['first']}-{rec['last']}"
        host = rec["hostname"] or "-"
        pid = rec["pid"] or "-"
        cmd = rec["cmd"] or "-"
        lines.append(
            f"  {rec['kind']:5s} {state_name:11s} {rec['ip']}:{rec['port']:<5} "
            f"host={host} pid={pid} cmd={cmd} ({seen})"
        )
    return "\n".join(lines)


def build_diag() -> str:
    lines = [
        f"TM_PROXY={TM_PROXY!r}",
        f"HTTPS_PROXY={os.environ.get('HTTPS_PROXY', '')!r}",
        f"HTTP_PROXY={os.environ.get('HTTP_PROXY', '')!r}",
        f"ALL_PROXY={os.environ.get('ALL_PROXY', '')!r}",
        f"NO_PROXY={os.environ.get('NO_PROXY', '')!r}",
        f"HEALTH_PORT={HEALTH_PORT}",
        f"proxy parsed: scheme={PSCHEME!r} host={PHOST!r} port={PPORT}",
        f"proxy host resolves: {PHOST} -> {PIP}",
        f"proxy TCP connect test:   {PROXY_TCP}",
        f"proxy SOCKS5 handshake:   {PROXY_SOCKS}",
    ]
    if not TM_PROXY:
        lines.append("WARNING: TM_PROXY is empty -> client connects direct (datacenter egress)")
    elif "FAIL" in PROXY_TCP:
        lines.append(
            "ROOT CAUSE LIKELY: proxy TCP unreachable from the container. "
            "Back4app can't reach a.rr2.kdns.fr:10800, so even if the binary "
            "honours HTTPS_PROXY it can't dial the proxy. Same symptom as a "
            "binary that ignores the env proxy. Fix: use a proxy whose host:port "
            "is reachable from Back4app's network (e.g. one you host on your own "
            "VPS, or a different residential provider)."
        )
    elif "FAIL" in PROXY_SOCKS:
        lines.append(
            "ROOT CAUSE LIKELY: proxy TCP reachable but SOCKS5 handshake fails "
            "(wrong proxy type, or the proxy requires an unsupported method)."
        )
    else:
        lines.append(
            "TCP + SOCKS5 OK from the container. If the cli STILL loops "
            "connecting->disconnected, the binary is ignoring HTTPS_PROXY env "
            "(static-musl build with reqwest's proxy feature off, or a "
            "hardcoded non-proxy connector). Forcing a static binary's traffic "
            "through SOCKS5 in a non-privileged container (no NET_ADMIN, no "
            "LD_PRELOAD) requires a userspace relay (gost) + /etc/hosts "
            "override, which IS installed by this image (entrypoint.sh + "
            "Dockerfile). If cli STILL loops after a Redeploy, hit "
            "/cli-target to see exactly which (host, ip:port) cli is reaching -- "
            "then we tighten the gost -L target and hosts entries."
        )
    # Also surface gost + hosts state so we can tell at a glance whether the
    # override is actually in effect, without having to dig through the logs.
    try:
        with open("/etc/hosts") as f:
            hosts_text = f.read()
    except Exception:
        hosts_text = "<unreadable>"
    hosts_hits = [
        line.strip() for line in hosts_text.splitlines()
        if ("traffmonetizer" in line.lower()) and not line.lstrip().startswith("#")
    ]
    lines.append("")
    lines.append(f"gost binary present: {os.path.exists('/usr/local/bin/gost')}")
    lines.append(f"/etc/hosts traffmonetizer entries: {hosts_hits or '<none>'}")
    return "\n".join(lines) + "\n"


DIAG = build_diag()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return  # silence per-request stderr noise

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/tcp-test":
            body = f"proxy host={PHOST} port={PPORT} -> {_tcp_test(PHOST, PPORT)}\n".encode("utf-8")
        elif path == "/socks-test":
            body = f"proxy SOCKS5 -> {_socks_connect(PHOST, PPORT, PUSER, PPWD)}\n".encode("utf-8")
        elif path == "/cli-target":
            # Spin up cli for 8s, sample /proc/net/{tcp,tcp6,udp,udp6} every
            # 1s, and return every PUBLIC (non-loopback, non-Docker-bridge)
            # remote endpoint seen. The 172.17.0.x subnet is filtered out so
            # the Back4app edge proxy's inbound connections don't pollute the
            # report. Resolves hostnames and maps socket inode -> pid/cmd
            # so we can tell whether the traffic actually came from `cli`.
            body = (
                f"cli observed outbound destinations (sampled 1Hz, 8s window):\n"
                + _cli_target(os.environ.get("TM_TOKEN", ""))
                + "\n"
            ).encode("utf-8")
        else:
            # /, /diag, /anything: always return the full diag dump. We do NOT
            # echo "ok" for unknown paths because Back4app's public URL proxy
            # has been observed to land on paths we don't expect (and on port
            # 80 instead of HEALTH_PORT). Returning the diag on every path
            # means the user always sees something useful no matter how
            # Back4app routes the request.
            body = DIAG.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def _serve(port: int) -> None:
    srv = socketserver.ThreadingTCPServer(("0.0.0.0", port), Handler)
    srv.allow_reuse_address = True
    srv.serve_forever()


def main() -> None:
    # Mirror the full diagnostic to stderr so it shows up in the Back4app
    # container Logs (which are flaky for this image but DID capture cli
    # stdout/stderr earlier). This removes the dependency on the public
    # /diag URL to read the connectivity test.
    print("[TM_DIAG_HTTP] diag server starting", file=sys.stderr, flush=True)
    print("[TM_DIAG_START]", file=sys.stderr, flush=True)
    for _line in DIAG.splitlines():
        print("[TM_DIAG] " + _line, file=sys.stderr, flush=True)
    print("[TM_DIAG_END]", file=sys.stderr, flush=True)

    # Back4app's public HTTPS URL terminates at their edge and forwards HTTP
    # to the container. The forwarding target port has been observed to vary
    # between deployments -- sometimes HEALTH_PORT (8080), sometimes the
    # canonical HTTP port 80. We probe for port 80 and listen there too so
    # the public URL never lands on Back4app's "not found" placeholder.
    ports = [HEALTH_PORT]
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("0.0.0.0", 80))
        s.close()
        ports.append(80)
        print(f"[TM_DIAG_HTTP] port 80 free, will also listen on 80", file=sys.stderr, flush=True)
    except OSError as e:
        print(f"[TM_DIAG_HTTP] port 80 unavailable ({e}); only on {HEALTH_PORT}", file=sys.stderr, flush=True)

    for p in ports:
        threading.Thread(target=_serve, args=(p,), daemon=True, name=f"diag-{p}").start()
        print(f"[TM_DIAG_HTTP] diag server listening on 0.0.0.0:{p}", file=sys.stderr, flush=True)

    # Keep main thread alive so the daemon HTTP server threads aren't
    # garbage-collected. serve_forever() in the worker threads handles
    # requests indefinitely.
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
