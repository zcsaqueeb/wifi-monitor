#!/usr/bin/env python3
"""
WiFi Monitor 4.7 - works with any WiFi and any router.

    python wifi_monitor.py                      open on this computer
    python wifi_monitor.py --host 0.0.0.0       also open on your phone
    python wifi_monitor.py --password SECRET    ask for a password
Router login: --router-user NAME --router-pass PASSWORD   (supply your own credentials)
Other options: --port 8080  --no-browser  --debug  --version  --plan-mbps 100  --auto-speedtest 6  --router-browser off
"""
import argparse, atexit, base64, csv, hashlib, hmac, html, http.cookiejar, io, ipaddress, json, logging, logging.handlers
import os, platform, re, secrets, signal, socket, ssl, subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request, webbrowser
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if sys.version_info < (3, 9):
    sys.exit("Please install Python 3.9 or newer.")
try:
    import psutil
except ImportError:
    sys.exit("One package is missing. Run:  pip install psutil")
try:
    import speedtest  # optional backup for the speed test
except ImportError:
    speedtest = None

__version__ = "4.7.0"
log = logging.getLogger("wifi_monitor")
DEBUG = {"on": False}
SETTINGS = {"password": ""}
ROUTER = {"user": "", "pass": "", "url": ""}  # credentials are supplied by the user
RLOGIN = Path(__file__).with_name("router_login.json")
PING_TARGETS = [("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443)]
SPEED_BASE = "https://speed.cloudflare.com"
SCAN_EVERY = 60

state = {
    "rate": {"down": 0, "up": 0}, "history": [],
    "devices": [], "scanning": False, "scan_time": None, "scan_net": None,
    "speedtest": {"status": "idle"}, "started": time.strftime("%H:%M:%S"),
    "latency": None, "router_ping": None, "wifi": None, "bands": None, "net": None, "router": {"found": False},
    "security": None, "ports": {}, "conns": None, "gw_mac": "", "gw_mac_changed": "",
    "router_login": {"status": "wait", "msg": "", "user": "admin", "default": False}, "router_clients": {}, "plan": 0, "router_profile": None,
}
lock = threading.Lock()

# Saved on disk so usage, devices and speed tests survive a restart.
DATA = Path(__file__).with_name("wifi_data.json")
db = {"daily": {}, "rdaily": {}, "devices": {}, "tests": [], "baseline": {}, "outages": [], "events": [],
      "devtime": {}, "presence": {}}


def load():
    try:
        db.update(json.loads(DATA.read_text()))
    except (OSError, ValueError):
        pass
    if not isinstance(db.get("baseline"), dict):  # older versions saved a text value here
        db["baseline"] = {}
    for key in ("outages", "events", "tests"):
        if not isinstance(db.get(key), list):
            db[key] = []
    for key in ("devtime", "presence"):
        if not isinstance(db.get(key), dict):
            db[key] = {}
    keep_from = (date.today() - timedelta(days=90)).isoformat()
    for k in [k for k in db["devtime"] if k < keep_from]:  # per-device time older than 3 months
        del db["devtime"][k]
    for k in [k for k in db["presence"] if k not in db["devices"]]:
        del db["presence"][k]
    cutoff = (date.today() - timedelta(days=90)).isoformat()  # forget devices not seen for 3 months
    for k in [k for k, r in db["devices"].items() if r.get("last") and r["last"][:10] < cutoff]:
        del db["devices"][k]
    for key in ("daily", "rdaily"):
        db.setdefault(key, {})
        for k in sorted(db[key])[:-400]:  # keep about 13 months
            del db[key][k]


def save():
    try:
        tmp = DATA.with_suffix(".tmp")
        tmp.write_text(json.dumps(db))
        os.replace(tmp, DATA)  # never leaves a half-written file
    except OSError:
        pass


# ---------- finding your network ----------
def run(cmd, timeout=4):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def norm_mac(m):
    return ":".join(p.zfill(2) for p in re.split(r"[:-]", m)).lower() if m else ""


def private_mac(m):
    try:
        return bool(int(m.split(":")[0], 16) & 2)  # phones hide their real address
    except ValueError:
        return False


def default_gateway():
    """The router's address. Works on Windows, Mac and Linux."""
    try:
        system = platform.system()
        if system == "Linux":
            for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                f = line.split()
                if f[1] == "00000000" and int(f[3], 16) & 2:
                    return socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
        elif system == "Darwin":
            m = re.search(r"gateway:\s*(\S+)", run(["route", "-n", "get", "default"]))
            return m.group(1) if m else None
        else:
            rows = re.findall(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+(\d+)",
                              run(["route", "print", "-4", "0.0.0.0"]), re.M)
            return min(rows, key=lambda r: int(r[1]))[0] if rows else None
    except (OSError, ValueError, IndexError):
        pass
    return None


def net_info():
    """The active connection: interface, this computer's IP, the network and the router."""
    gw = default_gateway()
    up = psutil.net_if_stats()
    best = None
    for name, addrs in psutil.net_if_addrs().items():
        if name in up and not up[name].isup:
            continue
        mac = next((a.address for a in addrs if a.family == psutil.AF_LINK), "")
        for a in addrs:
            if a.family != socket.AF_INET or not a.netmask or a.address.startswith(("127.", "169.254.")):
                continue
            net = ipaddress.ip_interface(f"{a.address}/{a.netmask}").network
            cand = {"ip": a.address, "iface": name, "net": net, "mac": norm_mac(mac), "gateway": gw}
            if gw and ipaddress.ip_address(gw) in net:
                return cand  # the interface that really reaches the router
            best = best or cand
    if best and not best["gateway"] and best["net"].num_addresses > 2:
        best["gateway"] = str(next(best["net"].hosts()))
    return best


def counters(iface):
    c = psutil.net_io_counters(pernic=True).get(iface)
    return (c.bytes_recv, c.bytes_sent) if c else (0, 0)


def wifi_info():
    """WiFi name, signal and details. Windows, Mac and Linux."""
    try:
        system = platform.system()
        if system == "Windows":
            o = run(["netsh", "wlan", "show", "interfaces"])
            ssid = re.search(r"^\s*SSID\s*:\s*(.+)$", o, re.M)
            sig = re.search(r"Signal\s*:\s*(\d+)%", o)
            if ssid and sig:
                radio = re.search(r"Radio type\s*:\s*(.+)", o)
                chan = re.search(r"Channel\s*:\s*(\d+)", o)
                rate = re.search(r"Receive rate \(Mbps\)\s*:\s*([\d.]+)", o)
                band = band_of(chan.group(1)) if chan else ""
                bits = [radio.group(1).strip()] if radio else []
                if chan:
                    bits.append((band + " ch " if band else "ch ") + chan.group(1))
                if rate:
                    bits.append(rate.group(1) + " Mbps")
                return {"ssid": ssid.group(1).strip(), "signal": int(sig.group(1)), "band": band,
                        "detail": " · ".join(bits)}
        elif system == "Darwin":
            o = run(["/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport", "-I"])
            ssid = re.search(r"\bSSID:\s*(.+)", o)
            rssi = re.search(r"agrCtlRSSI:\s*(-?\d+)", o)
            if ssid and rssi:
                return {"ssid": ssid.group(1).strip(), "signal": max(0, min(100, 2 * (int(rssi.group(1)) + 100))), "detail": ""}
        else:
            for line in run(["nmcli", "-t", "-f", "active,ssid,signal,chan,rate", "dev", "wifi"]).splitlines():
                p = re.split(r"(?<!\\):", line)
                if p[0] == "yes" and len(p) >= 5:
                    return {"ssid": p[1].replace("\\:", ":"), "signal": int(p[2]), "detail": f"Channel {p[3]} · {p[4]}"}
    except (ValueError, IndexError):
        pass
    return None


WIFI_BANDS = {"at": 0, "data": None}


def band_of(channel):
    """2.4 GHz, 5 GHz or 6 GHz, from a WiFi channel number."""
    try:
        ch = int(str(channel).strip())
    except (TypeError, ValueError):
        return ""
    if 1 <= ch <= 14:
        return "2.4 GHz"
    if 32 <= ch <= 196:
        return "5 GHz"
    return "6 GHz" if ch > 196 else ""


def band_word(text):
    """'2.4G', '5G', '5 GHz' -> the band name routers put in their client tables."""
    t = re.sub(r"\s+", "", str(text or "")).upper()
    return {"2.4G": "2.4 GHz", "2.4GHZ": "2.4 GHz", "5G": "5 GHz", "5GHZ": "5 GHz",
            "6G": "6 GHz", "6GHZ": "6 GHz"}.get(t, "")


def base_name(ssid):
    """'Example-WiFi', 'Example-WiFi-5G' and 'Example-WiFi_2.4G' are the same network on two bands."""
    return re.sub(r"[\s_-]*(?:2\.4\s*g(?:hz)?|5\s*g(?:hz)?|6\s*g(?:hz)?)$", "", (ssid or "").strip(), flags=re.I).strip().lower()


def wifi_bands():
    """Both WiFi radios, 2.4 GHz and 5 GHz: what your own network looks like on each one.
    A scan costs a second or two, so the answer is kept for two minutes."""
    if WIFI_BANDS["data"] and time.time() - WIFI_BANDS["at"] < 120:
        return WIFI_BANDS["data"]
    you, seen = {}, []
    system = platform.system()
    try:
        if system == "Windows":
            o = run(["netsh", "wlan", "show", "interfaces"])
            ssid = re.search(r"^\s*SSID\s*:\s*(.+)$", o, re.M)
            sig = re.search(r"Signal\s*:\s*(\d+)%", o)
            chan = re.search(r"Channel\s*:\s*(\d+)", o)
            if ssid:
                you = {"ssid": ssid.group(1).strip(), "signal": int(sig.group(1)) if sig else None,
                       "channel": chan.group(1) if chan else "", "band": band_of(chan.group(1)) if chan else ""}
            nets = run(["netsh", "wlan", "show", "networks", "mode=bssid"], 10)
            for block in re.split(r"(?m)^\s*(?=SSID\s+\d+\s*:)", nets):  # one block per network
                name = re.search(r"(?m)^\s*SSID\s+\d+\s*:\s*(.+)", block)
                if not name:
                    continue
                for bss in re.split(r"(?m)^\s*(?=BSSID\s+\d+\s*:)", block)[1:]:  # one block per access point
                    c, s = re.search(r"Channel\s*:\s*(\d+)", bss), re.search(r"Signal\s*:\s*(\d+)%", bss)
                    if c and band_of(c.group(1)):
                        seen.append({"ssid": name.group(1).strip(), "channel": c.group(1), "band": band_of(c.group(1)),
                                     "signal": int(s.group(1)) if s else None})
        elif system == "Darwin":
            air = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
            for line in run([air, "-s"], 10).splitlines()[1:]:
                p = line.split()
                if len(p) >= 4 and re.fullmatch(r"-?\d+", p[2]):
                    ch = p[3].split(",")[0]
                    seen.append({"ssid": p[0], "channel": ch, "band": band_of(ch),
                                 "signal": max(0, min(100, 2 * (int(p[2]) + 100)))})
            o = run([air, "-I"])
            ssid, rssi = re.search(r"\bSSID:\s*(.+)", o), re.search(r"agrCtlRSSI:\s*(-?\d+)", o)
            ch = re.search(r"\bchannel:\s*(\d+)", o)
            if ssid:
                you = {"ssid": ssid.group(1).strip(), "channel": ch.group(1) if ch else "",
                       "band": band_of(ch.group(1)) if ch else "",
                       "signal": max(0, min(100, 2 * (int(rssi.group(1)) + 100))) if rssi else None}
        else:
            for line in run(["nmcli", "-t", "-f", "active,ssid,chan,signal", "dev", "wifi"], 10).splitlines():
                p = re.split(r"(?<!\\):", line)
                if len(p) < 4:
                    continue
                ch = re.sub(r"\D", "", p[2])
                item = {"ssid": p[1].replace("\\:", ":"), "channel": ch, "band": band_of(ch),
                        "signal": int(p[3]) if p[3].isdigit() else None}
                if item["band"]:
                    seen.append(item)
                    if p[0] == "yes":
                        you = item
    except (ValueError, IndexError):
        pass
    if not you and not seen:
        data = {"you": {}, "bands": []}
        WIFI_BANDS.update(at=time.time(), data=data)
        return data
    mine = base_name(you.get("ssid", ""))

    def pick(band):
        heard = [s for s in seen if s["band"] == band]
        ours = [s for s in heard if mine and base_name(s["ssid"]) == mine]
        pool = ours or heard
        return max(pool, key=lambda s: s["signal"] or 0) if pool else None

    rows = []
    for band in ["2.4 GHz", "5 GHz"] + (["6 GHz"] if any(s["band"] == "6 GHz" for s in seen) else []):
        p = pick(band) or (you if you.get("band") == band else None)
        rows.append({"name": band, "ssid": (p or {}).get("ssid", ""), "channel": (p or {}).get("channel", ""),
                     "signal": (p or {}).get("signal"), "here": you.get("band") == band})
    data = {"you": you, "bands": rows}
    WIFI_BANDS.update(at=time.time(), data=data)
    return data


# ---------- what is open on your own devices (a careful look, not an attack) ----------
PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS", 443: "HTTPS",
         445: "SMB file sharing", 554: "RTSP camera stream", 1900: "UPnP", 3389: "Remote Desktop",
         8080: "HTTP admin", 8443: "HTTPS admin"}
RISKY_PORTS = {21, 23, 139, 445, 3389}


def port_check(ip, ports=None, wait=0.6):
    """Which of the usual service ports answer on one of your own devices."""
    def one(port):
        sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sk.settimeout(wait)
        try:
            return port if sk.connect_ex((ip, port)) == 0 else None
        except OSError:
            return None
        finally:
            sk.close()
    with ThreadPoolExecutor(len(ports or PORTS)) as ex:
        return sorted(p for p in ex.map(one, ports or PORTS) if p)


# ---------- what this computer is talking to right now ----------
DNS_CACHE, DNS_POOL = {}, ThreadPoolExecutor(8)


def host_of(ip):
    """The name behind an address, when it has one. Never waits long."""
    if ip in DNS_CACHE:
        return DNS_CACHE[ip]
    name = ""
    if ip and not re.match(r"^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", ip):
        try:
            name = DNS_POOL.submit(lambda: socket.gethostbyaddr(ip)[0]).result(timeout=0.8)
        except Exception:
            name = ""
    DNS_CACHE[ip] = name or ""
    return DNS_CACHE[ip]


def local_connections():
    """Established connections of this computer, with the program that opened each one."""
    rows, procs = [], {}
    system = platform.system()
    if system == "Windows":
        for line in run(["tasklist", "/fo", "csv", "/nh"], 8).splitlines():
            bits = [x.strip('"') for x in line.split('","')]
            if len(bits) >= 2:
                procs[bits[1]] = bits[0]
        for line in run(["netstat", "-ano"], 8).splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[0] not in ("TCP", "UDP"):
                continue
            local, remote, pid = parts[1], parts[2], parts[-1]
            state = parts[3] if len(parts) >= 5 else ""
            if state and state != "ESTABLISHED":
                continue
            ip, _, port = remote.rpartition(":")
            ip = ip.strip("[]")
            if not ip or ip in ("*", "0.0.0.0", "::", "::1") or ip.startswith(("127.", "0.")):
                continue
            rows.append({"proc": procs.get(pid, "pid " + pid), "ip": ip, "port": port})
    elif system == "Linux":
        for line in run(["ss", "-tunp"], 8).splitlines()[1:]:
            parts = line.split()
            if len(parts) < 6:
                continue
            ip, _, port = parts[5].rpartition(":")
            if not ip or ip.startswith(("127.", "0.", "::1")):
                continue
            who = re.search(r'\(\(\"([^\"]+)\"', line)
            rows.append({"proc": who.group(1) if who else "unknown", "ip": ip.strip("[]"), "port": port})
    else:
        return {"list": [], "count": 0, "when": time.strftime("%H:%M:%S"),
                "note": "Connection details are shown on Windows and Linux."}
    merged = {}
    for r in rows:
        key = (r["proc"], r["ip"], r["port"])
        merged[key] = merged.get(key, 0) + 1
    out = [{"proc": k[0], "ip": k[1], "port": k[2], "n": c} for k, c in merged.items()]
    out.sort(key=lambda r: -r["n"])
    for r in out[:8]:
        r["host"] = host_of(r["ip"])
    return {"list": out[:12], "count": len(rows), "when": time.strftime("%H:%M:%S")}


# ---------- the security check ----------
def security_report():
    """A plain-words check of your own network: what a careful look around would find."""
    with lock:
        devs = [dict(d) for d in state["devices"]]
        known = dict(db["devices"])
        rl = dict(state["router_login"])
        prof = dict(state["router_profile"] or {})
        ports = dict(state["ports"])
        changed = state.get("gw_mac_changed", "")
        wifi = dict(state["wifi"] or {})
        base = db["baseline"].get(state["scan_net"], "")
    bad, good = [], []
    if changed:
        bad.append({"level": "high", "title": "Your router's hardware address changed",
                    "advice": "That is the classic sign of someone intercepting traffic. Restart the router; if it changes again, reset it."})
    else:
        good.append("Your router's hardware address has not changed.")
    if rl.get("default"):
        bad.append({"level": "high", "title": "The router still uses the factory admin/admin login",
                    "advice": "Anyone on your WiFi could change your router settings. Change that password on the router's own page."})
    elif rl.get("status") == "ok":
        good.append("The router login is not the factory default.")
    if prof.get("url", "").startswith("http://"):
        bad.append({"level": "medium", "title": "The router's admin page is plain HTTP",
                    "advice": "Fine on your own network; just never open it from outside."})
    unnamed = [d for d in devs if not known.get(d["id"], {}).get("nick")
               and known.get(d["id"], {}).get("first", "") > base]
    if unnamed:
        bad.append({"level": "medium", "title": f"{len(unnamed)} device(s) joined after your first scan and have no name",
                    "advice": "Name them in Connected devices, so a stranger stands out next time."})
    else:
        good.append("Every device that joined your network has a name.")
    for ip, open_ports in ports.items():
        risky = [p for p in open_ports if p in RISKY_PORTS]
        if risky:
            bad.append({"level": "high", "title": f"{ip} answers on {', '.join(PORTS[p] for p in risky)}",
                        "advice": "Turn that service off on the device unless you really use it."})
    if not bad:
        good.append("No device on your network exposes Telnet, FTP, SMB or Remote Desktop.")
    if not wifi:
        bad.append({"level": "low", "title": "This computer is on a cable, so the WiFi radio is invisible to it",
                    "advice": "Nothing to fix; run the tool on a WiFi laptop to see signal and bands."})
    score = max(0, 100 - sum({"high": 30, "medium": 15, "low": 5}[f["level"]] for f in bad))
    return {"score": score, "findings": bad, "good": good, "checked": time.strftime("%H:%M:%S"),
            "grade": "Good" if score >= 85 else "Fair" if score >= 60 else "Needs attention"}


# ---------- live speed, usage, ping ----------
def sampler():
    info, iface, last, tick = None, None, None, 0
    while True:
        if tick % 10 == 0:  # follows you if you switch between WiFi and cable
            info = net_info()
            with lock:
                state["net"] = {"ip": info["ip"], "iface": info["iface"], "cidr": str(info["net"]),
                                "gateway": info["gateway"]} if info else None
            if info and info["gateway"]:
                gwmac = neighbors().get(info["gateway"], "")
                with lock:
                    if gwmac:
                        if state["gw_mac"] and gwmac != state["gw_mac"]:
                            state["gw_mac_changed"] = f"{state['gw_mac']} -> {gwmac}"
                            add_event("security", f"Your router's hardware address changed from {state['gw_mac']} to {gwmac}")
                        state["gw_mac"] = state["gw_mac"] or gwmac
        want = info["iface"] if info else None
        if want != iface:
            iface, last = want, (counters(want) if want else None)
        time.sleep(1)
        tick += 1
        if not iface:
            continue
        now = counters(iface)
        d, u = max(0, now[0] - last[0]), max(0, now[1] - last[1])
        last = now
        with lock:
            state["rate"] = {"down": d, "up": u}
            state["history"] = (state["history"] + [[d, u]])[-60:]
            row = db["daily"].setdefault(date.today().isoformat(), [0, 0])
            row[0] += d
            row[1] += u
            if tick % 30 == 0:
                save()


def tcp_ms(host, port, timeout=2):
    t = time.time()
    try:
        socket.create_connection((host, port), timeout=timeout).close()
    except ConnectionRefusedError:
        pass  # a refusal still proves the machine answered
    except OSError:
        return None
    return (time.time() - t) * 1000


def summarize(samples):
    ok = [x for x in samples if x is not None]
    return {"avg": sum(ok) / len(ok) if ok else None,
            "jitter": sum(abs(a - b) for a, b in zip(ok, ok[1:])) / (len(ok) - 1) if len(ok) > 1 else 0,
            "loss": 100 * (len(samples) - len(ok)) / len(samples)}


def latency_loop():
    net_s, rt_s, i = [], [], 0
    while True:
        ms = next((m for m in (tcp_ms(h, p) for h, p in PING_TARGETS) if m is not None), None)
        gw = (state["net"] or {}).get("gateway")
        rms = next((m for p in (80, 443, 53) if (m := tcp_ms(gw, p, 1)) is not None), None) if gw else None
        net_s, rt_s = (net_s + [ms])[-20:], (rt_s + [rms])[-20:]
        track_outage(ms is not None, rms is not None)
        with lock:
            state["latency"] = summarize(net_s)
            state["router_ping"] = summarize(rt_s) if gw else None
        if i % 3 == 0:
            w = wifi_info()
            b = wifi_bands()
            with lock:
                state["wifi"], state["bands"] = w, b
        i += 1
        time.sleep(2)


def diagnose(L, R):
    """Plain-words answer to: is it my WiFi, my router or my internet?"""
    if not L:
        return None
    router_ok = R and R["avg"] is not None
    if L["avg"] is None:
        return {"level": "bad", "text": "No internet. " + (
            "Your router answers, so the problem is the router's internet line or your provider."
            if router_ok else "Check that this computer is connected to the WiFi.")}
    if L["loss"] > 10 or L["jitter"] > 40:
        return {"level": "warn", "text": "The connection is unstable. Move closer to the router or check what else is using the network."}
    if router_ok and R["avg"] > 30:
        return {"level": "warn", "text": "The link to your router is slow. The WiFi signal is weak or the network is busy."}
    return {"level": "ok", "text": "Your connection looks healthy."}


# ---------- router stats over UPnP (no password, any brand that supports it) ----------
def local_name(tag):
    return tag.split("}")[-1]


def ssdp_find(gateway, ip):
    msg = ('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\n'
           'ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n').encode()
    urls = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((ip, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
        s.settimeout(1.0)
        s.sendto(msg, ("239.255.255.250", 1900))
        if gateway:
            s.sendto(msg, (gateway, 1900))
        end = time.time() + 3
        while time.time() < end:
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                continue
            m = re.search(r"(?im)^location:\s*(\S+)", data.decode("latin-1"))
            if m and m.group(1) not in urls:
                p = urllib.parse.urlparse(m.group(1))
                try:
                    if p.scheme == "http" and ipaddress.ip_address(p.hostname).is_private:
                        urls.append(m.group(1))  # only local http addresses are trusted
                except (ValueError, TypeError):
                    pass
    except OSError:
        pass
    finally:
        s.close()
    return sorted(urls, key=lambda u: not (gateway and gateway in u))


def upnp_describe(url):
    root = ET.fromstring(urllib.request.urlopen(url, timeout=3).read(300000))
    first, services = {}, {}
    for el in root.iter():
        t = local_name(el.tag)
        if t in ("friendlyName", "manufacturer", "modelName") and el.text:
            first.setdefault(t, el.text.strip())
        if t == "service":
            kids = {local_name(k.tag): (k.text or "").strip() for k in el}
            if kids.get("serviceType") and kids.get("controlURL"):
                services[kids["serviceType"]] = urllib.parse.urljoin(url, kids["controlURL"])
    return {"name": first.get("friendlyName", ""), "vendor": first.get("manufacturer", ""),
            "model": first.get("modelName", ""), "services": services}


def pick(d, key):
    return next(((t, u) for t, u in d["services"].items() if key in t), (None, None))


def soap(url, stype, action):
    body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
            f'<u:{action} xmlns:u="{stype}"/></s:Body></s:Envelope>').encode()
    req = urllib.request.Request(url, body, {"Content-Type": 'text/xml; charset="utf-8"',
                                             "SOAPAction": f'"{stype}#{action}"'})
    root = ET.fromstring(urllib.request.urlopen(req, timeout=3).read(65536))
    return {local_name(e.tag): (e.text or "") for e in root.iter()}


def try_soap(*a):
    try:
        return soap(*a)
    except (OSError, ET.ParseError):
        return {}


def counter_delta(new, old):
    if new >= old:
        return new - old
    return new + (2 ** 32 - old) if old > 2 ** 32 - 2 ** 28 else new  # counter wrapped, or router restarted


def router_loop():
    dev, last, fails, n = None, None, 0, 0
    while True:
        info = net_info()
        if not info:
            time.sleep(5)
            continue
        if dev is None:
            for url in ssdp_find(info["gateway"], info["ip"]):
                try:
                    d = upnp_describe(url)
                except (OSError, ET.ParseError):
                    continue
                ct, cu = pick(d, "WANCommonInterfaceConfig")
                kt, ku = pick(d, "WANIPConnection")
                if not cu:
                    kt, ku = pick(d, "WANPPPConnection")
                if cu:
                    dev, last, fails, n = dict(d, ct=ct, cu=cu, kt=kt, ku=ku, stats=True), None, 0, 0
                    break
            if dev is None:
                with lock:
                    state["router"] = {"found": False}
                time.sleep(30)
                continue
        try:
            rx = int(soap(dev["cu"], dev["ct"], "GetTotalBytesReceived")["NewTotalBytesReceived"])
            tx = int(soap(dev["cu"], dev["ct"], "GetTotalBytesSent")["NewTotalBytesSent"])
            now, fails = time.time(), 0
            extra = {}
            if n % 15 == 0 and dev["ku"]:
                extra = try_soap(dev["ku"], dev["kt"], "GetExternalIPAddress")
                extra.update(try_soap(dev["ku"], dev["kt"], "GetStatusInfo"))
            with lock:
                r = state["router"]
                r.update(found=True, stats=True, name=dev["name"], vendor=dev["vendor"], model=dev["model"])
                if extra:
                    r["ext_ip"] = extra.get("NewExternalIPAddress", "")
                    r["uptime"] = int(extra.get("NewUptime") or 0)
                if last:
                    dt = max(now - last[2], 0.5)
                    dd, du = counter_delta(rx, last[0]), counter_delta(tx, last[1])
                    r["rate"] = {"down": dd / dt, "up": du / dt}
                    row = db["rdaily"].setdefault(date.today().isoformat(), [0, 0])
                    row[0] += dd
                    row[1] += du
                else:
                    r["rate"] = {"down": 0, "up": 0}
            last, n = (rx, tx, now), n + 1
            time.sleep(2)
        except KeyError:  # router has no usage counters
            with lock:
                state["router"] = {"found": True, "stats": False, "name": dev["name"],
                                   "vendor": dev["vendor"], "model": dev["model"]}
            time.sleep(60)
        except (OSError, ValueError, ET.ParseError):
            fails += 1
            if fails >= 5:
                dev = None
            time.sleep(2)


# ---------- devices ----------
def neighbors():
    """Who the computer has talked to recently (IP and MAC address)."""
    out = {}
    arp = Path("/proc/net/arp")
    if arp.exists():
        for line in arp.read_text().splitlines()[1:]:
            f = line.split()
            if len(f) >= 4 and f[2] != "0x0":
                out[f[0]] = f[3]
    else:
        text = run(["arp", "-a"]) or run(["ip", "neigh"])
        for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)[^\n]*?((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})", text):
            out[m.group(1)] = m.group(2)
    return {ip: norm_mac(m) for ip, m in out.items()
            if norm_mac(m) not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")}


def host_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def scan():
    with lock:
        if state["scanning"]:
            return
        state["scanning"] = True
    try:
        info = net_info()
        if not info:
            return
        net = info["net"]
        if net.num_addresses > 1024:  # big network: scan the 1000 addresses around you
            net = ipaddress.ip_network(f'{info["ip"]}/22', strict=False)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(2):  # a tiny packet to every address makes each device show up
            for h in net.hosts():
                try:
                    s.sendto(b"", (str(h), 9))
                except OSError:
                    pass
            time.sleep(1.2)
        s.close()
        found = {ip: mac for ip, mac in neighbors().items()
                 if ipaddress.ip_address(ip) in net and ip != info["ip"]}
        found[info["ip"]] = info["mac"] or "unknown"
        ex = ThreadPoolExecutor(32)
        futs = {ip: ex.submit(host_name, ip) for ip in found}
        wait(futs.values(), timeout=6)
        ex.shutdown(wait=False, cancel_futures=True)
        with ThreadPoolExecutor(16) as ex:  # Windows names, then smart TVs, printers and so on
            nb = dict(zip(found, ex.map(netbios_name, found)))
        upnp = ssdp_devices(info["ip"])
        cidr, stamp = str(net), time.strftime("%Y-%m-%d %H:%M")
        devs = [{"id": f"{cidr}|{mac}", "ip": ip, "mac": mac, "name": (futs[ip].result() if futs[ip].done() else "") or "Unknown",
                 "me": ip == info["ip"], "gw": ip == info["gateway"]} for ip, mac in found.items()]
        devs.sort(key=lambda d: ipaddress.ip_address(d["ip"]))
        with lock:
            day, hour = date.today().isoformat(), time.localtime().tm_hour
            had_base = cidr in db["baseline"]
            db["baseline"].setdefault(cidr, stamp)  # devices that appear later are marked New
            for d in devs:
                fresh = d["id"] not in db["devices"]
                rec = db["devices"].setdefault(d["id"], {"first": stamp, "net": cidr})
                rec.update(last=stamp, ip=d["ip"])
                rec.update({k: v for k, v in (("host", d["name"] if d["name"] != "Unknown" else ""), ("nb", nb.get(d["ip"])),
                                              ("upnp", upnp.get(d["ip"]))) if v})
                rec["ident"] = identify(d["mac"], rec, state["router_clients"].get(d["mac"], {}))
                spent = db["devtime"].setdefault(day, {})  # how long each device was here today
                spent[d["id"]] = spent.get(d["id"], 0) + SCAN_EVERY
                here = db["presence"].setdefault(d["id"], {})
                if here.get("day") != day:
                    here.clear()
                    here.update(day=day, hours=[0] * 24)
                here["hours"][hour] = 1
                if fresh and had_base:
                    i = rec["ident"]
                    add_event("device", f"New device joined: {i['name'] if i['name'] != 'Unknown' else (i['maker'] or d['mac'])} ({d['ip']})")
            state.update(devices=devs, scan_time=time.strftime("%H:%M:%S"), scan_net=cidr)
            save()
    finally:
        with lock:
            state["scanning"] = False


def conn_loop():
    while True:
        try:
            got = local_connections()
            with lock:
                state["conns"] = got
        except OSError:
            pass
        time.sleep(5)


def security_loop():
    time.sleep(20)
    while True:
        try:
            got = security_report()
            with lock:
                state["security"] = got
        except (OSError, KeyError):
            pass
        time.sleep(60)


def auto_scan():
    while True:
        scan()
        time.sleep(SCAN_EVERY)


# ---------- speed test (built in, no extra install) ----------
UA = {"User-Agent": "Mozilla/5.0 (WiFi Monitor)"}


def measure(worker, seconds, warm=1.5, n=4):
    counts = [0] * n
    stop = time.time() + warm + seconds
    for i in range(n):
        threading.Thread(target=worker, args=(stop, counts, i), daemon=True).start()
    time.sleep(warm)
    a, t0 = sum(counts), time.time()  # skip the slow start
    time.sleep(seconds)
    b, t1 = sum(counts), time.time()
    return (b - a) * 8 / max(t1 - t0, 0.1) / 1e6


def builtin_speedtest(put):
    def down(stop, counts, i):
        while time.time() < stop:
            try:
                with urllib.request.urlopen(urllib.request.Request(f"{SPEED_BASE}/__down?bytes=50000000", headers=UA), timeout=8) as r:
                    while time.time() < stop:
                        chunk = r.read(65536)
                        if not chunk:
                            break
                        counts[i] += len(chunk)
            except OSError:
                time.sleep(0.3)

    def up(stop, counts, i):
        data = os.urandom(400_000)
        while time.time() < stop:
            try:
                urllib.request.urlopen(urllib.request.Request(f"{SPEED_BASE}/__up", data, UA), timeout=8).read()
                counts[i] += len(data)
            except OSError:
                time.sleep(0.3)

    put(status="running", msg="Testing download...")
    d = measure(down, 7)
    if d <= 0:
        return None
    put(status="running", msg="Testing upload...")
    u = measure(up, 5)
    colo = ""
    try:
        colo = urllib.request.urlopen(urllib.request.Request(f"{SPEED_BASE}/__down?bytes=0", headers=UA), timeout=5).headers.get("cf-meta-colo", "")
    except OSError:
        pass
    return d, u, "Cloudflare" + (f" ({colo})" if colo else "")


def run_speedtest():
    def put(**kw):
        with lock:
            state["speedtest"] = kw

    res = None
    try:
        res = builtin_speedtest(put)
    except (OSError, ValueError):
        pass
    if res is None and speedtest:
        try:
            put(status="running", msg="Trying the backup test...")
            s = speedtest.Speedtest()
            s.get_best_server()
            d, u, r = s.download(), s.upload(), s.results.dict()
            res = (d / 1e6, u / 1e6, f'{r["server"]["sponsor"]}, {r["server"]["name"]}')
        except Exception:
            res = None
    if res is None:
        return put(status="error", msg="Could not reach a speed test server. Check that the internet works.")
    ping = (state["latency"] or {}).get("avg")
    put(status="done", down=res[0], up=res[1], ping=ping, server=res[2], time=time.strftime("%H:%M:%S"))
    with lock:
        db["tests"] = (db["tests"] + [{"t": time.strftime("%d %b %H:%M"), "down": res[0], "up": res[1], "ping": ping}])[-30:]
        save()


# ---------- history: outages and events ----------
OUT = {"first": None, "fails": 0, "since": None, "cause": "", "last": 0}


def add_event(kind, text):
    """Adds a line to the history. The caller must hold the lock."""
    db["events"] = (db["events"] + [{"t": time.strftime("%Y-%m-%d %H:%M"), "kind": kind, "text": text}])[-100:]


def fmt_dur(sec):
    h, r = divmod(int(sec), 3600)
    m, s = divmod(r, 60)
    return f"{h} h {m} min" if h else f"{m} min {s} s" if m else f"{s} s"


def track_outage(up, router_ok, now=None):
    """Writes down each time the internet stopped working, for how long, and who is to blame."""
    now = now or time.time()
    with lock:
        if now - OUT["last"] > 30:  # the computer was asleep: that is not an outage
            OUT.update(first=None, fails=0, since=None)
        OUT["last"] = now
        if up:
            if OUT["since"]:
                db["outages"] = (db["outages"] + [{"start": OUT["since"], "end": now, "cause": OUT["cause"]}])[-100:]
                add_event("outage", f"Internet was down for {fmt_dur(now - OUT['since'])} ({OUT['cause']})")
            OUT.update(first=None, fails=0, since=None)
        else:
            if OUT["fails"] == 0:
                OUT["first"] = now
            OUT["fails"] += 1
            if OUT["fails"] == 2 and not OUT["since"]:
                OUT.update(since=OUT["first"], cause="provider or router line" if router_ok else "WiFi or router not answering")


def auto_speedtest_loop(hours):
    """Tests your speed every few hours, so you can see how your provider does over time."""
    wait = 60
    while True:
        time.sleep(wait)
        wait = hours * 3600
        while state["rate"]["down"] > 250_000:  # someone is downloading: wait so the test is fair
            time.sleep(60)
        with lock:
            busy = state["speedtest"]["status"] == "running"
            if not busy:
                state["speedtest"] = {"status": "running", "msg": "Scheduled test..."}
        if not busy:
            run_speedtest()


# ---------- production helpers ----------
def supervise(fn):
    """Runs a background job forever. If it ever crashes, the reason is logged and it restarts."""
    def runner():
        while True:
            try:
                fn()
                return  # a job that ends on purpose stays ended
            except Exception:
                log.exception("%s crashed, restarting in 5 seconds", getattr(fn, "__name__", "job"))
                time.sleep(5)
    return runner


def dbg(msg):
    log.debug(msg)
    if DEBUG["on"]:
        try:
            with open(Path(__file__).with_name("router_debug.txt"), "a", encoding="utf-8") as f:
                f.write(msg + "\n")
        except OSError:
            pass


def load_router_login():
    try:
        ROUTER.update({k: str(v) for k, v in json.loads(RLOGIN.read_text()).items() if k in ROUTER})
    except (OSError, ValueError):
        pass


def save_router_login():
    try:
        RLOGIN.write_text(json.dumps(ROUTER))
        os.chmod(RLOGIN, 0o600)  # only you can read the saved router password
    except OSError:
        pass


# ---------- who made it, what is it ----------
OUI_FILE = Path(__file__).with_name("oui.csv")
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
oui = {}


def load_oui():
    """Maker names from MAC addresses. Downloads the public IEEE list once (about 4 MB) and keeps it."""
    try:
        if not OUI_FILE.exists() or time.time() - OUI_FILE.stat().st_mtime > 90 * 86400:
            OUI_FILE.write_bytes(urllib.request.urlopen(urllib.request.Request(OUI_URL, headers=UA), timeout=20).read(20_000_000))
    except OSError:
        log.info("could not download the maker list")
    try:
        for row in csv.reader(io.StringIO(OUI_FILE.read_text(encoding="utf-8", errors="ignore"))):
            if len(row) >= 3 and re.fullmatch(r"[0-9A-F]{6}", row[1]):
                oui[row[1]] = row[2].strip()
    except OSError:
        pass


def tidy(name):
    for _ in range(3):
        name = re.sub(r"[\s,.]*\b(?:inc|ltd|llc|co|corp|corporation|company|limited|gmbh|pte|technologies|technology|"
                      r"electronics|communications|communication|international|mobile)\b\.?\s*$", "", name, flags=re.I).strip(" ,.")
    return name.title() if name.isupper() else name


def maker_of(mac):
    return "" if private_mac(mac) else tidy(oui.get(mac.replace(":", "").upper()[:6], ""))


GUESS = [  # (word in the device name, label or label prefix, kind)
    (r"iphone", "iPhone", "phone"), (r"ipad", "iPad", "tablet"), (r"macbook", "MacBook", "laptop"),
    (r"\bimac|mac-?mini", "Mac", "computer"), (r"apple-?watch", "Apple Watch", "watch"),
    (r"galaxy[-_ ]?\w+(?:[-_ ]\w+)?", "Samsung ", "phone"), (r"redmi[-_ ]?\w+(?:[-_ ]\w+)*", "Xiaomi ", "phone"),
    (r"poco[-_ ]?\w+", "Xiaomi ", "phone"), (r"\bmi[-_ ]?\d+\w*", "Xiaomi ", "phone"),
    (r"oneplus[-_ ]?\w*", "", "phone"), (r"realme[-_ ]?\w*", "", "phone"), (r"vivo[-_ ]?\w*", "", "phone"),
    (r"oppo[-_ ]?\w*|cph\d{4}", "Oppo ", "phone"), (r"pixel[-_ ]?\w*", "Google ", "phone"),
    (r"android", "Android phone", "phone"), (r"desktop-\w+|win-\w+", "Windows PC", "computer"),
    (r"laptop-\w+", "Windows laptop", "laptop"),
    (r"\btv\b|bravia|roku|fire-?tv|fire-?stick|chromecast|androidtv|webos|tizen", "Smart TV or streamer", "tv"),
    (r"printer|epson|laserjet|brother", "Printer", "printer"), (r"echo|alexa|homepod", "Smart speaker", "speaker"),
    (r"esp[-_]?\w+|tuya|smartlife|shelly|sonoff", "Smart home device", "iot"),
    (r"playstation|\bps[45]\b|xbox|nintendo", "Game console", "console"),
    (r"camera|ipcam|hikvision|dahua", "Camera", "camera"),
]


def guess(name):
    """Model and type guessed from the device name, for example Galaxy-S21 becomes Samsung Galaxy S21."""
    for pat, label, kind in GUESS:
        m = re.search(pat, name, re.I)
        if m:
            text = re.sub(r"[-_]+", " ", m.group(0)).strip().title()
            return (label + text if label.endswith(" ") else text if label == "" else label), kind
    return "", ""


def netbios_name(ip):
    """Windows PCs and many printers tell their name when asked on UDP port 137."""
    q = b"\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CK" + b"A" * 30 + b"\x00\x00\x21\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.8)
    try:
        s.sendto(q, (ip, 137))
        r = s.recv(1024)
        for i in range(r[56]):
            o = 57 + 18 * i
            if r[o + 15] == 0 and not r[o + 16] & 0x80:
                return r[o:o + 15].decode("ascii", "ignore").strip()
    except (OSError, IndexError):
        pass
    finally:
        s.close()
    return ""


def ssdp_devices(ip):
    """Smart TVs, printers, consoles and more announce their name and model on the network."""
    msg = b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n'
    locs = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((ip, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
        s.settimeout(0.5)
        s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + 3
        while time.time() < end:
            try:
                data, (host, _) = s.recvfrom(4096)
            except socket.timeout:
                continue
            m = re.search(r"(?im)^location:\s*(http://\S+)", data.decode("latin-1"))
            if m and urllib.parse.urlparse(m.group(1)).hostname == host:
                locs.setdefault(host, m.group(1))
    except OSError:
        pass
    finally:
        s.close()

    def one(item):
        try:
            d = upnp_describe(item[1])
        except (OSError, ET.ParseError, ValueError):
            return item[0], None
        return item[0], {"name": d["name"], "maker": d["vendor"], "model": d["model"]}

    with ThreadPoolExecutor(8) as ex:
        return {h: v for h, v in ex.map(one, list(locs.items())[:40]) if v and (v["name"] or v["model"])}


def identify(mac, rec, rc):
    """The best name, model, maker and type we can find for one device."""
    up = rec.get("upnp") or {}
    names = [rc.get("name"), rec.get("nb"), up.get("name"), rec.get("host")]
    name = next((n for n in names if n and n != "Unknown" and not IP_RE.fullmatch(n)), "")
    if "." in name:
        name = name.split(".")[0]  # router.lan becomes router
    label, kind = guess(name or "")
    return {"name": name or "Unknown", "model": up.get("model") or label,
            "maker": maker_of(mac) or tidy(up.get("maker", "")), "kind": kind}


# ---------- passwords the router scrambles itself (RSA + AES, nothing extra to install) ----------
# Many GPON and fibre routers encrypt the whole login form in the page with JavaScript: a random
# AES key locks the form, and that key travels inside an RSA envelope. These few lines do the same
# in plain Python, so the tool can log in without a browser.
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a):
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


def _aes_keys(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= RCON[i // 4 - 1]
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]


def _aes_block(block, keys):
    s = [block[i] ^ keys[0][i] for i in range(16)]
    for rnd in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
        if rnd < 10:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c:c + 4]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] ^= t ^ _xtime(a0 ^ a1)
                s[c + 1] ^= t ^ _xtime(a1 ^ a2)
                s[c + 2] ^= t ^ _xtime(a2 ^ a3)
                s[c + 3] ^= t ^ _xtime(a3 ^ a0)
        s = [s[i] ^ keys[rnd][i] for i in range(16)]
    return bytes(s)


def aes_cbc(data, key, iv):
    """AES-128-CBC with the zero padding the router's own page adds."""
    data += b"\x00" * (-len(data) % 16)
    keys, prev, out = _aes_keys(key), iv, bytearray()
    for i in range(0, len(data), 16):
        prev = _aes_block(bytes(a ^ b for a, b in zip(data[i:i + 16], prev)), keys)
        out += prev
    return bytes(out)


def _der(buf, i):
    tag, ln = buf[i], buf[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        ln, i = int.from_bytes(buf[i:i + k], "big"), i + k
    return tag, buf[i:i + ln], i + ln


def rsa_key(text):
    """The (modulus, exponent) of an RSA public key written as PEM, as base64 or inside a script."""
    for body in re.findall(r"[A-Za-z0-9+/]{80,}={0,2}", re.sub(r"\s+", "", re.sub(r"-----[^-]+-----", "", text)))[:3]:
        try:
            der = base64.b64decode(body + "=" * (-len(body) % 4))
            tag, seq, _ = _der(der, 0)
            tag, first, pos = _der(seq, 0)
            if tag == 0x30:  # the usual wrapper: skip the algorithm name and unwrap the key itself
                tag, bits, _ = _der(seq, pos)
                tag, seq, _ = _der(bits, 1)
                tag, first, pos = _der(seq, 0)
            n = int.from_bytes(first, "big")
            tag, e, _ = _der(seq, pos)
            if tag == 0x02 and n.bit_length() >= 256:
                return n, int.from_bytes(e, "big")
        except (IndexError, ValueError):
            continue
    return None


def rsa_encrypt(text, n, e):
    """RSA with the padding these pages use (PKCS #1 v1.5), in plain Python."""
    k = (n.bit_length() + 7) // 8
    if len(text) > k - 11:
        raise ValueError("the router's key is too small for this")
    pad = bytes(b or 1 for b in os.urandom(k - len(text) - 3))
    return pow(int.from_bytes(b"\x00\x02" + pad + b"\x00" + text, "big"), e, n).to_bytes(k, "big")


def b64(raw):
    return base64.b64encode(raw).decode()


def b64url(raw):
    """What sjcl.codec.base64url writes: no padding, - and _ instead of + and /."""
    return b64(raw).replace("+", "-").replace("/", "_").rstrip("=")


def b64url_escape(text):
    """What crypto_page.base64url_escape writes: + and / swapped, and = kept as ."""
    if isinstance(text, bytes):
        text = b64(text)
    return text.replace("+", "-").replace("/", "_").replace("=", ".")


# ---------- read the device list from the router itself ----------
MAC_RE = re.compile(r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])")
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
NOT_NAME = re.compile(r"^(?:dynamic|static|active|inactive|online|offline|yes|no|true|false|wireless|wired|ethernet|lan|wlan|"
                      r"wifi|dhcp|ssid|connected|disconnected|unknown|n/?a|none|null|hostname|host name|mac|ip|ipv4|ipv6|"
                      r"name|type|status|usb|\d+(?:\.\d+)?\s*(?:g|ghz|mbps|s|sec|min|h)?|-+|\*)$", re.I)
NAME_KEY = re.compile(r"(?:host_?name|device_?name|client_?name|dev_?name|friendly_?name|\bname)[\"']?\s*[:=]\s*[\"']([^\"']{1,40})[\"']", re.I)
SKIP = re.compile(r"logout|logoff|reboot|restart|reset|factory|restore|upgrade|firmware|delete|remove|clear|save|apply|backup|"
                  r"\.(?:js|css|png|jpe?g|gif|ico|svg|woff2?)(?:\?|$)", re.I)
LIKELY = re.compile(r"lan|dhcp|client|device|host|station|wlan|wifi|assoc|status|user|attach|overview|arp|home|main|network", re.I)
LINK_RE = re.compile(r"[\"']([\w./?=&%-]+\.(?:asp|aspx|html?|gch|cgi|cmd|php|jsp|lp)(?:\?[\w=&.%-]*)?)[\"']", re.I)
# Read-only pages that many router brands use for the connected devices list.
CLIENT_PATHS = ["/dhcpinfo.html", "/DEV_device.htm", "/userRpm/AssignedIpAddrListRpm.htm",
                "/getpage.gch?pid=1002&nextpage=net_dhcp_dynamic_t.gch", "/appGet.cgi?hook=get_clientlist()",
                "/html/bbsp/common/GetLanUserDevInfo.asp", "/html/bbsp/common/GetLanUserInfo.asp"]


def extract_clients(text):
    """Finds devices (MAC, IP and name) in any router page: tables, JSON or script data."""
    text = html.unescape(text)
    sep = r"</tr>" if re.search(r"</tr>", text, re.I) else r"\}\s*,\s*\{" if re.search(r"\}\s*,\s*\{", text) else r"\n"
    out = []
    for chunk in re.split(sep, text, flags=re.I):
        if sep == r"</tr>" and "<tr" in chunk.lower():
            chunk = chunk[chunk.lower().rfind("<tr"):]  # only this table row, not the menu above it
        m = MAC_RE.search(chunk)
        if not m:
            continue
        mac = norm_mac(m.group(0))
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        ip = next((i for i in IP_RE.findall(chunk) if not i.startswith(("0.", "255.")) and all(int(p) < 256 for p in i.split("."))), "")
        km = NAME_KEY.search(chunk)
        name = km.group(1).strip() if km else next(
            (t for t in (x.strip(" '\t\r\n:") for x in re.split(r"<[^>]*>|[,;|\"]", chunk))
             if t and len(t) <= 40 and re.search(r"[A-Za-z]", t) and not re.search(r"[=(){}/\\<>]", t)
             and not MAC_RE.search(t) and not IP_RE.search(t) and not NOT_NAME.match(t)
             and not re.search(r"\.\d+(?:\.|$)", t)), "")  # skips ids like Host.1
        band = re.search(r"(?<![\w.])(2\.4\s*G(?:Hz)?|5\s*G(?:Hz)?|6\s*G(?:Hz)?)(?![\w])", chunk, re.I)
        used = sum(int(float(v) * {"B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}[u.upper()])
                   for v, u in re.findall(r"(?<![\w.])(\d+(?:\.\d+)?)\s*(B|KB|MB|GB|TB)(?![\w])", chunk, re.I))
        out.append({"mac": mac, "ip": ip, "name": "" if NOT_NAME.match(name) else name,
                    "band": band_word(band.group(1)) if band else "", "used": used})
    return out


def parse_form(page):
    """The login form of a router page: (action, method, fields), or None."""
    for fm in re.finditer(r"<form\b([^>]*)>(.*?)</form>", page, re.S | re.I):
        if re.search(r"type\s*=\s*[\"']?password", fm.group(2), re.I):
            a = re.search(r"action\s*=\s*[\"']?([^\"'\s>]*)", fm.group(1), re.I)
            me = re.search(r"method\s*=\s*[\"']?(\w+)", fm.group(1), re.I)
            fields = [dict(re.findall(r"([\w-]+)\s*=\s*[\"']([^\"']*)[\"']", i)) for i in re.findall(r"<input\b([^>]*)>", fm.group(2), re.I)]
            return (a.group(1) if a else ""), (me.group(1).lower() if me else "post"), fields
    return None


BROWSER_UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
              "Accept": "text/html,application/xhtml+xml,application/json,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9"}
LOGIN_PATHS = ["/login.html", "/login.asp", "/login.htm", "/admin/login.asp", "/login"]
START_PATHS = ["/index.html", "/main.html", "/home.asp", "/status.asp", "/admin/status.asp"]
HINTS = {"md5": r"md5", "base64": r"base64|btoa", "sha256": r"sha-?256", "RSA/AES": r"\brsa\b|jsencrypt|cryptojs|\baes\b|encryptpassword"}
BRANDS = [("Huawei", r"X_HW_Token|GetRandCount|huawei|HG\d{3,4}|gpon|echolife|\bont\b"), ("ZTE", r"Frm_Logintoken|ZXHN|zte"),
          ("Nokia", r"nokia|G-\d{3}W|alcatel"), ("Syrotech or Realtek", r"boaform|syrotech|realtek"), ("TP-Link", r"tp-?link|tplinkwifi"),
          ("Tenda", r"tenda"), ("D-Link", r"d-?link"), ("Netgear", r"netgear"), ("Asus", r"asus"), ("Jio", r"jio"), ("Airtel", r"airtel")]
ERR_RE = re.compile(r"invalid (?:user|pass)|incorrect|wrong (?:user|pass)|login (?:fail|error)|authentication fail|locked|too many", re.I)


def detect_brand(text):
    return next((name for name, pat in BRANDS if re.search(pat, text, re.I)), "")


def form_snippet(page):
    """The login form with every value removed, so the report never contains a token or password."""
    f = re.search(r"<form\b.*?</form>", page, re.S | re.I)
    return re.sub(r"\s+", " ", re.sub(r"(value\s*=\s*)([\"'])(.*?)\2", r"\1\2...\2", f.group(0) if f else "", flags=re.S | re.I))[:1200]


def script_lines(page):
    lines = []
    for ln in page.splitlines():
        if "<input" in ln.lower() or not re.search(r"md5|base64|btoa|sha\d|encrypt|token|\brsa\b|\baes\b", ln, re.I):
            continue
        ln = re.sub(r"(value\s*=\s*)([\"'])(.*?)\2", r"\1\2...\2", re.sub(r"\s+", " ", ln.strip()), flags=re.I)
        lines.append(re.sub(r"[\"'](?=[A-Za-z0-9+/=_-]*\d)[A-Za-z0-9+/=_-]{8,}[\"']", '"..."', ln)[:180])  # hides tokens and keys
    return lines[:6]


def write_report(text):
    try:
        Path(__file__).with_name("router_debug.txt").write_text(text, encoding="utf-8")
    except OSError:
        pass


class RouterClient:
    """Logs in to the router's own web page and reads its list of connected devices."""

    def __init__(self, base, user, pw):
        self.base, self.user, self.pw, self.key = base.rstrip("/"), user, pw, (base, user, pw)
        ctx = None
        try:
            if ipaddress.ip_address(urllib.parse.urlparse(self.base).hostname).is_private:
                ctx = ssl.create_default_context()  # routers use self-signed certificates
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        except (ValueError, TypeError):
            pass
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar),
                                              *([urllib.request.HTTPSHandler(context=ctx)] if ctx else []))
        self.auth, self.good, self.report, self.landing, self.last = {}, set(), [], None, {}
        self.profile, self.visited = {}, set()

    def note(self, line):
        self.report.append(line)
        dbg(line)

    def get(self, path, data=None, referer=None):
        if path.startswith("http") and not path.startswith(self.base):
            raise ValueError("outside the router")
        url = path if path.startswith("http") else self.base + (path if path.startswith("/") else "/" + path)
        headers = {**BROWSER_UA, **self.auth}
        if referer:  # many routers refuse a login that does not come from their own page
            headers.update(Referer=referer, Origin=self.base)
        with self.op.open(urllib.request.Request(url, data, headers), timeout=6) as r:
            f = urllib.parse.urlparse(r.geturl())
            self.last = {"status": r.status, "path": f.path + ("?" + f.query if f.query else ""), "server": r.headers.get("Server", "")}
            if f"{f.scheme}://{f.netloc}" != self.base and f.hostname == urllib.parse.urlparse(self.base).hostname:
                self.base = f"{f.scheme}://{f.netloc}"  # the router moved us to https
            return r.read(600_000).decode("utf-8", "ignore")

    def rel(self, from_path, link):
        u = urllib.parse.urljoin(self.base + (from_path if from_path.startswith("/") else "/" + from_path), link)
        return u[len(self.base):] if u.startswith(self.base + "/") else None

    def find_login(self, first, guess=True):
        """The page that holds the login form. Follows redirects and tries the usual login pages."""
        queue, tried = [("/", first)], []
        while queue and len(tried) < 8:
            path, page = queue.pop(0)
            if path in tried:
                continue
            tried.append(path)
            if page is None:
                try:
                    page = self.get(path)
                except (OSError, ValueError):
                    continue
            if parse_form(page):
                return path, page
            for t in re.findall(r"(?:url=|location(?:\.href)?\s*=\s*|replace\()\s*[\"']?([\w./?=&%-]+)", page, re.I)[:3]:
                r = self.rel(path, t)
                if r:
                    queue.append((r, None))
            if path == "/" and guess:
                queue += [(p, None) for p in LOGIN_PATHS]
        return None, first

    def authenticated(self):
        """A device list shows MAC addresses, and only when you are logged in."""
        for p in ["/"] + CLIENT_PATHS + ([self.landing] if self.landing else []):
            try:
                if extract_clients(self.get(p)):
                    return True
            except (OSError, ValueError):
                continue
        return False

    def fail_msg(self, brand, hints, no_form=False):
        who = f"your {brand} router" if brand else "your router"
        return (f"Could not log in to {who}. "
                + ("Its login page cannot be filled in by this tool yet. " if no_form else
                   "The username or password may be wrong, or the login works in a way this tool does not know yet. ")
                + ("Its login page scrambles the password with RSA or AES, and this tool could not read the key it uses. " if "RSA/AES" in hints else "")
                + "Open the login report below and send it to me so I can add your router.")

    def login(self):
        self.report = []
        try:
            first = self.get("/")
        except urllib.error.HTTPError as e:
            if e.code != 401:
                return False, f"The router answered with error {e.code}."
            self.auth = {"Authorization": "Basic " + base64.b64encode(f"{self.user}:{self.pw}".encode()).decode()}
            try:
                self.get("/")
                return True, "ok"
            except urllib.error.HTTPError:
                self.note("password prompt (HTTP Basic) rejected the username or password")
                return False, "The router says the username or password is wrong."
            except OSError:
                return False, "Could not open the router page."
        except (OSError, ValueError):
            return False, "Could not open the router page. Check the router address."
        path, page = self.find_login(first)
        text = page or first
        brand = detect_brand(text + " " + self.last.get("server", ""))
        hints = [k for k, pat in HINTS.items() if re.search(pat, text, re.I)]
        title = re.search(r"<title>(.*?)</title>", text, re.I | re.S)
        self.note(f"page title: {title.group(1).strip()[:60] if title else '-'} | server: {self.last.get('server') or '-'} | "
                  f"brand guess: {brand or 'unknown'} | login page: {path or '/'} | password hints: {hints or 'none'}")
        model = MODEL_RE.search(f"{title.group(1) if title else ''} {text}")
        self.profile = {"brand": brand, "model": model.group(0) if model else "", "server": self.last.get("server", "")}
        if re.search(r"X_HW_Token|GetRandCount", text) and "RSA/AES" not in hints:
            return (True, "ok") if self.login_huawei() else (False, self.fail_msg(brand or "Huawei", hints))
        if "RSA/AES" in hints and re.search(r"encrypt_post_data|encryptdata|encrypted=1|jsencrypt", text, re.I):
            ok, why = self.login_crypto(page or first)  # one try only, so the router does not lock you out
            self.note(f"encrypted login (RSA + AES): {why}")
            if ok:
                return True, "ok"
            if why != "no public key on the login page":
                who = f"your {brand} router" if brand else "your router"
                return False, (f"Could not log in to {who}. It seals the password with RSA and AES, and this tool sent it "
                               "the same way the page does, but the router said no. Check the username and password, "
                               "or open the login report below and send it to me.")
        form = parse_form(page) if page else None
        if not form:
            if re.search(r"type\s*=\s*[\"']?password", text, re.I):
                self.note("a password box exists but not inside a usable form")
                return False, self.fail_msg(brand, hints, no_form=True)
            return True, "ok"  # no login needed
        self.note("login form: " + form_snippet(page))
        for ln in script_lines(text):
            self.note("script: " + ln)
        variants = [("plain", lambda p: p)]
        if "RSA/AES" not in hints:  # a scrambled password is never sent as md5 or base64
            if "md5" in hints:
                variants.append(("md5", lambda p: hashlib.md5(p.encode()).hexdigest()))
            if "base64" in hints:
                variants.append(("base64", lambda p: base64.b64encode(p.encode()).decode()))
            if "sha256" in hints:
                variants.append(("sha256", lambda p: hashlib.sha256(p.encode()).hexdigest()))
        for name, fn in variants:  # only the methods the page itself mentions, to avoid locking you out
            if self.try_form(path, fn, name):
                return True, "ok"
        return False, self.fail_msg(brand, hints)

    def try_form(self, path, fn, name):
        try:
            form = parse_form(self.get(path))  # fresh page each time, tokens are often single use
        except (OSError, ValueError):
            return False
        if not form:
            return self.authenticated()
        action, method, fields = form
        texts = [f for f in fields if f.get("name") and (f.get("type") or "text").lower() in ("text", "email", "tel")]
        user_f = next((f for f in texts if re.search(r"user|name|account|login", f["name"], re.I)), texts[0] if texts else None)
        data, submit = {}, False
        for f in fields:
            n, t = f.get("name"), (f.get("type") or "text").lower()
            if not n:
                continue
            if t == "password":
                data[n] = fn(self.pw)
            elif t == "hidden":
                data[n] = f.get("value", "")
            elif f is user_f:
                data[n] = self.user
            elif t == "submit" and not submit:
                data[n], submit = f.get("value", ""), True
        act = (action or "").strip()
        if not act or act.lower().startswith(("javascript:", "#")):  # the page's own script sends it
            url, method = self.base + path, "post"
        else:
            url = urllib.parse.urljoin(self.base + path, act)
        body, ref = urllib.parse.urlencode(data), self.base + path
        status, resp = 0, ""
        try:
            resp = self.get(url, body.encode(), ref) if method == "post" else self.get(url + ("&" if "?" in url else "?") + body, None, ref)
            status = self.last.get("status", 0)
        except urllib.error.HTTPError as e:
            status = e.code
        except (OSError, ValueError):
            pass
        err = bool(ERR_RE.search(resp))
        still = self.find_login(None, guess=False)[0] is not None
        self.note(f"attempt '{name}': HTTP {status}, ended at {self.last.get('path')}, cookies {sorted(c.name for c in self.jar)}, "
                  f"login form still shown: {still}, error words in reply: {err}, fields sent: {sorted(data)}")
        if err:
            return False
        self.landing = self.last.get("path")
        return self.authenticated() or not still

    def login_huawei(self):
        try:
            tok = self.get("/asp/GetRandCount.asp", b"", self.base + "/").strip().lstrip("\ufeff")
            body = urllib.parse.urlencode({"UserName": self.user, "PassWord": base64.b64encode(self.pw.encode()).decode(),
                                           "Language": "english", "x.X_HW_Token": tok})
            self.get("/login.cgi", body.encode(), self.base + "/")
        except (OSError, ValueError) as e:
            self.note(f"Huawei-style login request failed: {e}")
            return False
        ok = self.authenticated()
        self.note(f"Huawei-style login: cookies {sorted(c.name for c in self.jar)}, device pages readable: {ok}")
        return ok

    PUBKEY_VAR = re.compile(r"(?:pub_?key|public_?key|rsa_?key|server_?key|encrypt_?key)\s*[:=]\s*[\"']([^\"']{80,})[\"']", re.I)

    def find_pubkey(self, page):
        """The router's RSA public key: on the login page, in one of its scripts, or at a known address."""
        m = self.PUBKEY_VAR.search(page)
        if m and rsa_key(m.group(1)):
            return rsa_key(m.group(1))
        sources = [s for s in re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", page, re.I)
                   if re.search(r"crypto|jsencrypt|login|encrypt|common", s, re.I)]
        sources += ["/js_glb/crypto_page.js", "/crypto_page.js", "/asp/GetPublicKey.asp"]
        for src in sources[:6]:
            try:
                text = self.get(self.rel("/", src) or src)
            except (OSError, ValueError):
                continue
            m = self.PUBKEY_VAR.search(text) or re.search(
                r"-----BEGIN [A-Z ]*PUBLIC KEY-----.+?-----END [A-Z ]*PUBLIC KEY-----", text, re.S)
            key = rsa_key(m.group(1) if m and m.groups() else (m.group(0) if m else ""))
            if key:
                self.note(f"the router's public key was found in {src}")
                return key
        return None

    def login_crypto(self, page):
        """The encrypted login that GPON and fibre routers use: the whole form is sealed with a
        random AES key, and that key travels inside an RSA envelope. One attempt only."""
        token = next(iter(re.findall(r"\btoken\s*[:=]\s*[\"']([^\"']{6,})[\"']", page, re.I)), "")
        nonce = next(iter(re.findall(r"\bnonce\s*[:=]\s*[\"']([^\"']{6,})[\"']", page, re.I)), "")
        key = self.find_pubkey(page)
        if not key:
            return False, "no public key on the login page"
        if not nonce:
            try:
                nonce = self.get("/asp/GetRandCount.asp", b"", self.base + "/").strip().lstrip("\ufeff")
            except (OSError, ValueError):
                nonce = ""
        # the page fills two throwaway values into the form, then seals everything below
        form = (f"&username={self.user}&password={urllib.parse.quote(self.pw, safe='')}&csrf_token={token}"
                f"&nonce={nonce}&enckey={b64url_escape(os.urandom(16))}&enciv={b64url_escape(os.urandom(16))}")
        aes_key, aes_iv = os.urandom(16), os.urandom(16)
        try:
            sealed = rsa_encrypt((b64(aes_key) + " " + b64(aes_iv)).encode(), *key)
        except (ValueError, TypeError) as e:
            return False, f"the router's key could not be used ({e})"
        body = "encrypted=1&ct=" + b64url(aes_cbc(form.encode(), aes_key, aes_iv)) + "&ck=" + b64url_escape(b64(sealed))
        for path in ("/login.cgi", "/"):
            try:
                reply = self.get(path, body.encode(), self.base + "/")
            except urllib.error.HTTPError as e:
                self.note(f"encrypted login to {path}: the router answered {e.code}")
                continue
            except (OSError, ValueError):
                self.note(f"encrypted login to {path}: could not be sent")
                continue
            ok = (self.authenticated() or bool(re.search(r"\"success\"\s*:\s*true", reply, re.I))
                  or self.find_login(None, guess=False)[0] is None)
            self.note(f"encrypted login to {path}: HTTP {self.last.get('status')}, "
                      f"cookies {sorted(c.name for c in self.jar)}, accepted: {ok}")
            if ok:
                self.landing = self.last.get("path")
                return True, "ok"
            return False, "the router turned the encrypted login down"
        return False, "the encrypted login could not be sent"

    def clients(self, full=False):
        out, seen = {}, set()
        todo = list(self.good) if self.good and not full else [p for p in ["/", self.landing] + START_PATHS + CLIENT_PATHS if p]
        while todo and len(seen) < 50:
            path = todo.pop(0)
            if path in seen:
                continue
            seen.add(path)
            time.sleep(0.05)  # be gentle with small router CPUs
            try:
                text = self.get(path)
            except urllib.error.HTTPError as e:
                if e.code == 401:
                    raise ValueError("session ended")
                continue
            except (OSError, ValueError):
                continue
            if parse_form(text):
                raise ValueError("session ended")
            found = extract_clients(text)
            if found:
                self.good.add(path)
                dbg(f"device list on {path}: {len(found)} devices")
            for c in found:
                out.setdefault(c["mac"], {}).update({k: v for k, v in c.items() if v})
            if full:
                rels = [r for r in (self.rel(path, link) for link in LINK_RE.findall(text)) if r and not SKIP.search(r)]
                todo[:0] = [r for r in rels if LIKELY.search(r) and r not in seen]
                todo += [r for r in rels if not LIKELY.search(r) and r not in seen]
        self.visited = seen
        if not out:
            self.good.clear()
        return out


# ---------- detect the router, and a real browser as the last resort ----------
MODEL_RE = re.compile(r"\b(GPON Home Gateway|EchoLife\s?[A-Za-z0-9]+|HG\d{3,4}[A-Za-z0-9]*|ZXHN\s?[A-Za-z0-9]+|F6\d{2}[A-Za-z]?\d?|G-\d{3,4}[A-Z]-?[A-Z]?|SY-[A-Z0-9-]+|"
                      r"Archer\s?[A-Za-z0-9]+|TL-[A-Za-z0-9]+|DIR-\d+|RT-[A-Za-z0-9]+)\b")
BROWSER = {"mode": "auto"}  # auto: use a real browser when the direct login fails. off: never
TEXT_GOOD = re.compile(r"device|client|dhcp|host|station|connected|\blan\b|wlan|wi-?fi|network|status|home|user|attach|overview", re.I)
TEXT_FIRST = re.compile(r"device|client|dhcp|host|station|connected", re.I)
TEXT_BAD = re.compile(r"log\s*out|sign\s*out|reboot|restart|reset|restore|factory|upgrade|firmware|delete|remove|clear|save|apply|backup|password|shutdown", re.I)
BTN_TEXT = re.compile(r"log\s*in|sign\s*in|submit|^ok$|enter", re.I)
JS_TEXTS = """() => [...document.querySelectorAll('a,button,li,span,div,td,p,label,input[type=button]')]
  .filter(e => e.offsetParent && e.children.length <= 1)
  .map(e => (e.innerText || e.value || '').trim()).filter(t => t && t.length < 40)"""
HINT_BROWSER = (" To log in like a real browser, install the optional browser mode with:  pip install playwright  "
                "(it uses the Edge or Chrome that is already on your computer). Then press Connect.")


def build_profile(c, info, mode):
    """Which router is this? Puts together everything we can learn without a password."""
    ev, brand, model = [], c.profile.get("brand", ""), c.profile.get("model", "")
    if brand or model:
        ev.append("login page")
    with lock:
        r, devs = dict(state["router"]), list(state["devices"])
    if r.get("found") and (r.get("vendor") or r.get("model")):
        brand = detect_brand(f"{r.get('vendor', '')} {r.get('model', '')}") or tidy(r.get("vendor", "")) or brand
        model = r.get("model") or model
        ev.append("UPnP")
    maker = maker_of(next((d["mac"] for d in devs if d.get("gw")), ""))
    if maker:
        ev.append(f"MAC maker: {maker}")
        brand = brand or detect_brand(maker) or maker
    return {"brand": brand, "model": model, "maker": maker, "server": c.profile.get("server", ""), "evidence": ev, "method": mode}


def browser_launcher(p):
    args = ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"] + os.environ.get("WIFI_MONITOR_BROWSER_ARGS", "").split()
    path = os.environ.get("WIFI_MONITOR_BROWSER")
    if path:
        return p.chromium.launch(executable_path=path, headless=True, args=args)
    for channel in ("msedge", "chrome"):  # browsers that are already installed
        try:
            return p.chromium.launch(channel=channel, headless=True, args=args)
        except Exception:
            continue
    return p.chromium.launch(headless=True, args=args)


def _label(el):
    try:
        return (el.inner_text() or el.get_attribute("value") or el.get_attribute("title") or "").strip()
    except Exception:
        return ""


def password_frame(page):
    for fr in page.frames:
        try:
            if fr.locator("input[type=password]:visible").count():
                return fr
        except Exception:
            continue
    return None


def open_page(page, url):
    """Opens the router page. ISP routers are slow and many never finish loading, so a timeout is
    not the end: if the login form is already there, that is enough."""
    why = ""
    for wait in ("domcontentloaded", "commit"):
        try:
            page.goto(url, wait_until=wait, timeout=20000)
            return ""
        except Exception as e:
            why = f"{type(e).__name__}: {str(e)[:160]}"
            try:
                if page.locator("input[type=password]").count():
                    return ""
            except Exception:
                pass
    return why


def browser_login(page, user, pw):
    """Types the username and password and presses the login button, like a person would."""
    fr = password_frame(page)
    if not fr:
        return True  # nothing to log in to
    try:
        users = fr.locator("input:visible:not([type=password]):not([type=hidden]):not([type=checkbox]):not([type=radio])"
                           ":not([type=submit]):not([type=button])")
        if users.count():
            users.first.fill(user)
        pwd = fr.locator("input[type=password]:visible").first
        pwd.fill(pw)
        btn = None
        for sel in ("button:visible", "input[type=submit]:visible", "input[type=button]:visible", "a:visible"):
            loc = fr.locator(sel)
            btn = next((loc.nth(i) for i in range(min(loc.count(), 12)) if BTN_TEXT.search(_label(loc.nth(i)))), None)
            if btn:
                break
        btn.click() if btn else pwd.press("Enter")
        try:
            page.wait_for_load_state("domcontentloaded", timeout=8000)
        except Exception:
            pass
        page.wait_for_timeout(1200)
        if password_frame(page) is not None:  # the page may want Enter, or a moment longer
            try:
                pwd.press("Enter")
            except Exception:
                pass
            page.wait_for_timeout(1200)
    except Exception:
        return False
    return password_frame(page) is None


def browser_collect(page, out):
    for fr in page.frames:
        try:
            for c in extract_clients(fr.content()):  # the page as it looks after its scripts ran
                out.setdefault(c["mac"], {}).update({k: v for k, v in c.items() if v})
        except Exception:
            continue


def browser_fetch(base, user, pw):
    """Logs in with a real browser, so routers that scramble the password still work.
    Returns (logged_in, message, clients, notes)."""
    from playwright.sync_api import sync_playwright
    notes, out, seen, clicked = [], {}, set(), []
    with sync_playwright() as p:
        browser = browser_launcher(p)
        try:
            page = browser.new_context(ignore_https_errors=True).new_page()
            page.set_default_timeout(15000)
            why = open_page(page, base)
            page.wait_for_timeout(1200)  # the page fills its own login form in a moment
            if why and not password_frame(page):
                notes.append(f"browser: the router page did not finish loading ({why})")
                return False, "The browser could not open the router page. Try Connect again, or open the page once by hand.", {}, notes
            if not browser_login(page, user, pw):
                notes.append("browser: the password box is still shown after logging in")
                return False, "The router did not accept the login in a real browser either. Check the username and password.", {}, notes
            browser_collect(page, out)
            extra = 0
            for _ in range(14):  # open the menu items that look like device lists, never reboot, reset or save
                if out:
                    extra += 1
                    if extra > 3:
                        break
                cand = None
                for fr in page.frames:
                    try:
                        texts = fr.evaluate(JS_TEXTS)
                    except Exception:
                        continue
                    cand = next(((fr, t) for t in sorted(set(texts), key=lambda t: (not TEXT_FIRST.search(t), t))
                                 if t not in seen and TEXT_GOOD.search(t) and not TEXT_BAD.search(t)), None)
                    if cand:
                        break
                if not cand:
                    break
                seen.add(cand[1])
                clicked.append(cand[1])
                try:
                    cand[0].get_by_text(cand[1], exact=True).first.click(timeout=3000)
                    page.wait_for_timeout(900)
                except Exception:
                    continue
                browser_collect(page, out)
            notes.append(f"browser: logged in, opened {clicked}, devices found: {len(out)}")
            return True, "ok", out, notes
        finally:
            browser.close()


def try_browser(base, user, pw):
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        return False, "", {}, ["browser mode is not installed"]
    try:
        return browser_fetch(base, user, pw)
    except Exception as e:  # a browser problem must never stop the tool
        log.exception("browser mode failed")
        return False, "The browser could not open the router page.", {}, [f"browser error: {type(e).__name__}: {str(e)[:200]}"]


RELOGIN = threading.Event()


def router_clients_loop():
    client, mode, key, cycle, head, notes = None, "", None, 0, "", []
    while True:
        info = net_info()
        base = ROUTER["url"] or (f"http://{info['gateway']}" if info and info["gateway"] else "")
        user, pw = ROUTER["user"], ROUTER["pass"]
        got, fresh = {}, False
        if RELOGIN.is_set():
            RELOGIN.clear()
            mode = ""
        if not base:
            RELOGIN.wait(10)
            continue
        if mode and key != (base, user, pw):
            mode = ""
        if not mode:
            with lock:
                state["router_login"].update(status="wait", user=user)
            key, fresh = (base, user, pw), True
            c = RouterClient(base, user, pw)
            ok, msg = c.login()
            notes = list(c.report)
            if ok:
                client, mode, cycle = c, "api", 0
            elif BROWSER["mode"] != "off":
                ok, bmsg, got, bnotes = try_browser(base, user, pw)
                notes += bnotes
                if ok:
                    mode, msg = "browser", "ok"
                elif "not installed" in " ".join(bnotes):
                    msg += HINT_BROWSER
                else:
                    msg = bmsg or msg
            profile = build_profile(c, info, mode)
            head = (f"WiFi Monitor {__version__} | {platform.system()}\nRouter address: {c.base}\n"
                    f"Detected: {profile['brand'] or 'unknown'} {profile['model']} ({', '.join(profile['evidence']) or 'no evidence'})\n")
            with lock:
                state["router_profile"] = profile
                state["router_login"].update(status="ok" if ok else "fail", msg=msg, user=user, method=mode,
                                             default=ok and (user, pw) == ("admin", "admin"),
                                             report="" if ok else head + f"Result: {msg}\n" + "\n".join(notes))
            if not ok:
                write_report(head + f"Result: {msg}\n" + "\n".join(notes))
                mode = ""
                RELOGIN.wait(1800)  # wrong password: wait, so the router does not lock you out
                continue
        if mode == "api":
            try:
                got = client.clients(full=cycle % 30 == 0)
                cycle += 1
            except (OSError, ValueError):
                mode = ""  # session ended: log in again
        elif mode == "browser" and not fresh:
            ok2, _, got, _ = try_browser(base, user, pw)
            if not ok2:
                mode = ""
        if mode:
            with lock:
                if got:
                    state["router_clients"] = got
                n = len(state["router_clients"])
                state["router_login"]["found"] = n
                if not n:
                    pages = f"pages checked: {sorted(client.visited)[:30]}" if client else ""
                    rep = head + "Result: logged in, but no device list was found\n" + "\n".join(notes) + "\n" + pages
                    state["router_login"]["report"] = rep
                else:
                    state["router_login"]["report"] = ""
            if not n:
                write_report(rep)
        RELOGIN.wait(60 if mode == "api" else 300)


def live_point():
    """One live reading, sent to the page every second."""
    with lock:
        r = dict(state["rate"] or {})
        return {"t": int(time.time()), "down": r.get("down", 0), "up": r.get("up", 0),
                "online": len(state["devices"])}


def snapshot():
    """Everything the dashboard needs."""
    with lock:
        day = date.today().isoformat()
        cidr, known = state["scan_net"], db["devices"]
        live = {d["id"] for d in state["devices"]}
        rc = state["router_clients"]
        rows = [dict(d, online=True, band=rc.get(d["mac"], {}).get("band", ""),
                     used=rc.get(d["mac"], {}).get("used", 0),
                     **identify(d["mac"], known.get(d["id"], {}), rc.get(d["mac"], {}))) for d in state["devices"]]
        rows += [dict({"name": "Unknown", "model": "", "maker": "", "kind": ""}, **r.get("ident", {}), id=k, mac=k.split("|")[-1],
                      ip=r.get("ip", "-"), online=False, me=False, gw=False, band="", used=0)
                 for k, r in known.items() if r.get("net") == cidr and k not in live]
        for r in rows:
            if r["gw"] and r["name"] == "Unknown":
                r["name"] = "Your router"
            if r["me"] and r["name"] == "Unknown":
                r["name"], r["model"] = socket.gethostname(), r["model"] or f"{platform.system()} computer"
        for r in rows:
            k = known.get(r["id"], {})
            r.update(nick=k.get("nick", ""), last=k.get("last", ""), first=k.get("first", ""),
                     private=private_mac(r["mac"]), new=k.get("first", "") > db["baseline"].get(cidr, ""))
        days = [(date.today() - timedelta(n)).isoformat() for n in range(29, -1, -1)]
        whole = any(db["rdaily"].get(k) for k in days)
        src = db["rdaily"] if whole else db["daily"]
        chart = {"source": "whole network" if whole else "this computer", "days": [[k, *src.get(k, [0, 0])] for k in days]}
        week = [o for o in db["outages"] if o["end"] > time.time() - 7 * 86400]
        month = lambda key: [sum(v[i] for k, v in db[key].items() if k[:7] == day[:7]) for i in (0, 1)]
        return dict({k: v for k, v in state.items() if k != "router_clients"}, devices=rows, online=len(live), today=db["daily"].get(day, [0, 0]), month=month("daily"),
                    rtoday=db["rdaily"].get(day, [0, 0]), rmonth=month("rdaily"), tests=db["tests"][-8:],
                    diag=diagnose(state["latency"], state["router_ping"]), chart=chart, events=db["events"][-12:][::-1],
                    devtime=db["devtime"].get(day, {}),
                    presence={k: (v.get("hours") or [0] * 24) if v.get("day") == day else [0] * 24
                              for k, v in db["presence"].items()},
                    outages7={"count": len(week), "seconds": sum(o["end"] - o["start"] for o in week)})


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>WiFi Monitor</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Anton&family=Inter:wght@400;600;700;800&display=swap" rel="stylesheet">
<style>
:root{--paper:#f3f1ea;--card:#fffdf7;--ink:#121212;--mute:#5a5952;--line:#121212;--down:#1c4fd6;--up:#d81e3e;--flash:#ffcc1f;--shadow:5px 5px 0}
*{box-sizing:border-box}
html,body{scrollbar-width:none;-ms-overflow-style:none}
html::-webkit-scrollbar,body::-webkit-scrollbar,.wrap::-webkit-scrollbar{width:0;height:0;display:none}
.wrap{scrollbar-width:none;-ms-overflow-style:none;-webkit-overflow-scrolling:touch}
canvas{max-width:100%}
.mini{height:88px;margin-top:10px}
.uband,.user{display:flex;align-items:center;gap:8px;padding:7px 0;border-top:1px dashed rgba(18,18,18,.16);min-width:0}
.uband:first-child,.user:first-child{border-top:0}
.uband b,.user b{flex:none;width:62px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.uband span,.user span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.uband em,.user em{font-style:normal;color:var(--mute);margin-left:auto;flex:none}
.dot{width:8px;height:8px;border-radius:50%;background:#18a558;flex:none;animation:pulse 1.6s infinite}
.user{cursor:pointer}
.finding{display:flex;gap:8px;padding:7px 0;border-top:1px dashed rgba(18,18,18,.16);min-width:0}
.finding:first-child{border-top:0}
.finding b{flex:none;width:62px}
.finding span{min-width:0;overflow-wrap:anywhere}
.seg{display:inline-flex;gap:5px;margin-left:auto;margin-right:10px}
.seg button{padding:2px 9px;font-size:11px;border-width:2px;border-radius:999px;background:transparent;color:var(--ink)}
.seg button.on{background:var(--ink);color:var(--paper)}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
padding:max(16px,env(safe-area-inset-top)) max(16px,env(safe-area-inset-right)) max(16px,env(safe-area-inset-bottom)) max(16px,env(safe-area-inset-left));
background-image:radial-gradient(var(--ink) .6px,transparent .6px);background-size:14px 14px;background-position:-7px -7px;background-attachment:fixed}
main{max-width:980px;margin:0 auto}
.masthead{display:flex;align-items:center;gap:14px;margin:4px 0 22px;flex-wrap:wrap}
h1{font-family:Anton,Inter,sans-serif;font-weight:400;letter-spacing:.5px;font-size:clamp(30px,8vw,46px);margin:0 0 6px;line-height:1;
-webkit-text-stroke:1.5px var(--ink);text-shadow:4px 4px 0 var(--flash)}
.stamp{font-family:Anton,sans-serif;font-size:12px;letter-spacing:1px;color:#fff;background:var(--up);border:2px solid var(--ink);
border-radius:50%;width:64px;height:64px;display:flex;align-items:center;justify-content:center;text-align:center;line-height:1.05;
transform:rotate(-9deg);flex:none;box-shadow:var(--shadow) var(--ink)}
.sub{color:var(--mute);margin:0;font-weight:600}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:14px}
.card{background:var(--card);border:3px solid var(--ink);border-radius:2px;padding:14px 16px;box-shadow:var(--shadow) var(--ink);position:relative;transition:transform .12s,box-shadow .12s}
@media(hover:hover){.card:hover{transform:translate(-2px,-2px);box-shadow:7px 7px 0 var(--ink)}}
.card h2{font-size:12.5px;font-weight:800;color:var(--ink);margin:0 0 6px;text-transform:uppercase;letter-spacing:.5px}
.hero .card{background:
  repeating-linear-gradient(115deg,rgba(18,18,18,.05) 0 2px,transparent 2px 10px),var(--card)}
.big{font-family:Anton,sans-serif;font-weight:400;font-size:clamp(24px,6vw,32px);font-variant-numeric:tabular-nums;line-height:1.1;
overflow-wrap:anywhere;-webkit-text-stroke:1px var(--ink)}
.res{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:12px;margin-bottom:8px}
.res .big{display:block}
.small{color:var(--mute);font-size:13px;font-weight:600}
.down{color:var(--down)}.up{color:var(--up)}
.chartwrap{position:relative}
canvas{width:100%;height:150px;display:block}
.live{display:inline-flex;align-items:center;gap:6px;font-family:Anton,sans-serif;font-size:12px;letter-spacing:1px;
background:var(--ink);color:#fff;padding:3px 10px 3px 8px;border-radius:99px;transform:rotate(-2deg)}
.live i{width:8px;height:8px;border-radius:50%;background:var(--up);display:block;animation:pulse 1.2s infinite}
@keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.35;transform:scale(1.4)}}
button{font:800 14px Inter,sans-serif;background:var(--ink);color:var(--paper);border:3px solid var(--ink);border-radius:2px;
padding:8px 14px;min-height:44px;cursor:pointer;box-shadow:4px 4px 0 var(--flash);transition:transform .08s,box-shadow .08s}
button:active{transform:translate(2px,2px);box-shadow:2px 2px 0 var(--flash)}
button:disabled{opacity:.5;cursor:wait;box-shadow:none}
button:focus-visible{outline:3px solid var(--down);outline-offset:2px}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:8px}
.row h2{margin:0}
.wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:8px 8px;border-bottom:2px solid var(--line);white-space:nowrap}
th{font-size:12px;color:var(--ink);font-weight:800;text-transform:uppercase;letter-spacing:.4px}
tbody tr{transition:background .1s}
@media(hover:hover){tbody tr:hover{background:rgba(18,18,18,.05)}}
.tag{font-family:Anton,sans-serif;font-size:11px;letter-spacing:.5px;background:var(--down);color:#fff;border:2px solid var(--ink);
border-radius:99px;padding:1px 8px;margin-left:6px;display:inline-block;transform:rotate(-3deg)}
td{overflow-wrap:anywhere}
.mid{font-weight:800;font-variant-numeric:tabular-nums;font-size:clamp(16px,4.5vw,20px);line-height:1.5;font-family:Inter,sans-serif}
.mid span{white-space:nowrap}
.off{opacity:.5}
.tag.warn{background:var(--flash);color:var(--ink)}
button.link{background:none;color:var(--down);border:0;box-shadow:none;padding:0 4px;margin-left:6px;min-height:0;font-weight:700;text-decoration:underline}
a{color:var(--down);font-weight:700}
.diag{margin-bottom:14px;font-weight:800;border-left:6px solid var(--line)}
.diag.ok{border-left-color:#1a8a4a}.diag.warn{border-left-color:#c97e00}.diag.bad{border-left-color:var(--up)}
.tag.soft{background:var(--paper);color:var(--ink)}
.form{display:flex;gap:8px;flex-wrap:wrap;margin-top:6px}
input{font:600 15px Inter,sans-serif;padding:8px 10px;min-height:44px;border:2px solid var(--ink);border-radius:2px;background:var(--card);
color:var(--ink);min-width:0;flex:1 1 150px}
input:focus-visible{outline:3px solid var(--down);outline-offset:1px}
@media(max-width:640px){
  .grid{grid-template-columns:1fr 1fr;gap:10px}
  .grid .card:last-child:nth-child(odd){grid-column:1/-1}
  .card{padding:12px}
  .row{flex-wrap:wrap}
  .row button{width:100%}
  canvas{height:120px}
  .wrap{overflow:visible}
  thead{display:none}
  table,tbody,tr,td{display:block;width:100%}
  tr{padding:10px 0;border-bottom:2px solid var(--line)}
  td{display:flex;justify-content:space-between;gap:12px;border:0;padding:2px 0;white-space:normal;text-align:right}
  td::before{content:attr(data-label);color:var(--mute);font-size:13px;text-align:left;flex:none;font-weight:700}
}
@media(min-width:1100px){main{max-width:1100px}}
@media(max-width:400px){.grid{grid-template-columns:1fr;gap:10px}.stamp{width:56px;height:56px;font-size:11px}}
@media(prefers-reduced-motion:reduce){.live i{animation:none}}
</style></head><body><main>

<div class="masthead">
  <div class="stamp" aria-hidden="true">ON<br>AIR</div>
  <div>
    <h1>WiFi Monitor</h1>
    <p class="sub">Live numbers for this network. Started at <span id="started"></span>.</p>
  </div>
</div>

<div class="grid hero">
  <div class="card"><h2>↓ Download now</h2><div class="big down" id="dn">0</div></div>
  <div class="card"><h2>↑ Upload now</h2><div class="big up" id="upn">0</div></div>
  <div class="card"><h2>Today</h2><div class="mid" id="today">0</div><div class="small">This device only</div></div>
  <div class="card"><h2>This month</h2><div class="mid" id="month">0</div><div class="small">Saved between runs</div></div>
  <div class="card"><h2>Users on WiFi</h2><div class="big" id="ucount">-</div><div class="small" id="utime">Not scanned yet</div></div>
</div>

<div id="diag" class="card diag" hidden></div>

<div class="card" style="margin-bottom:14px">
  <div class="row"><h2>Your router</h2><a id="gwlink" href="#" target="_blank" rel="noopener" hidden>Open router page</a></div>
  <div id="router" class="small">Looking for your router...</div>
  <div id="rprof" class="small" style="margin-top:6px"></div>
  <div class="small" style="margin-top:12px"><b>Router login</b> (used only on your own network, so names and models come from the router)</div>
  <div class="form">
    <input id="ru" placeholder="Router username" value="admin" autocomplete="username" aria-label="Router username">
    <input id="rp" type="password" placeholder="Router password" autocomplete="current-password" aria-label="Router password">
    <button id="rb">Connect to router</button>
  </div>
  <div id="rlstat" class="small" style="margin-top:8px" aria-live="polite"></div>
  <details id="repbox" hidden style="margin-top:8px"><summary>Login report (send this to get your router supported)</summary>
    <pre id="rep" class="small" style="white-space:pre-wrap;overflow-wrap:anywhere"></pre><button id="cp">Copy report</button></details>

</div>

<div class="grid">
  <div class="card"><h2>Ping</h2><div class="big" id="ping">-</div><div class="small" id="pingq">Checking...</div></div>
  <div class="card"><h2>Jitter</h2><div class="big" id="jit">-</div><div class="small">Lower is better</div></div>
  <div class="card"><h2>Packet loss</h2><div class="big" id="loss">-</div><div class="small">Last 40 seconds</div></div>
  <div class="card"><h2>WiFi signal</h2><div class="big" id="sig">-</div><div class="small" id="ssid"></div></div>
</div>

<div class="card" style="margin-bottom:14px">
  <div class="row"><h2>Security</h2><span class="small" id="seccheck"></span></div>
  <div class="big" id="secscore">-</div>
  <div class="small" id="secgrade">Checking your network...</div>
  <div id="secbody" class="small" style="margin-top:8px"></div>
</div>

<div class="card" style="margin-bottom:14px">
  <div class="row"><h2>WiFi bands</h2><span class="small" id="bandyou"></span></div>
  <div id="bands" class="small">Checking 2.4 GHz and 5 GHz...</div>
</div>

<div class="card" style="margin-bottom:14px">
  <div class="row"><h2>Live</h2>
    <span class="seg" role="group" aria-label="How much of the live chart to show">
      <button data-w="60">1m</button><button data-w="300" class="on">5m</button><button data-w="900">15m</button>
    </span>
    <span class="live" aria-hidden="true"><i></i>LIVE</span></div>
  <div class="chartwrap"><canvas id="g" role="img" aria-label="Live download and upload speed, scrolling in real time"></canvas></div>
  <div class="small"><span class="down">■ download</span> &nbsp; <span class="up">■ upload</span> &nbsp; <span id="gwin">streaming now, last 5 minutes</span></div>
</div>

<div class="card" style="margin-bottom:14px">
  <div class="row"><h2>Who is using it now</h2><span class="live"><i></i><span id="uusing">0</span>&nbsp;ONLINE</span></div>
  <div id="using" class="small">Press Scan network to see who is connected.</div>
</div>

<div class="card" style="margin-bottom:14px">
  <div class="row"><h2>This computer is talking to</h2><span class="small" id="connwhen"></span></div>
  <div id="conns" class="small">Reading connections...</div>
</div>

<div class="card" id="devcard" style="margin-bottom:14px" hidden>
  <div class="row"><h2 id="dtitle">Device</h2><button id="dclose">Close</button></div>
  <div id="dbody" class="small"></div>
  <canvas id="dpres" class="mini" style="height:32px" role="img" aria-label="Hours this device was online today" hidden></canvas>
  <div class="small" id="dnote" style="margin-top:6px"></div>
  <button id="dports" style="margin-top:8px">Check open ports</button>
</div>

<div class="card" style="margin-bottom:14px">
  <div class="row"><h2>Speed test</h2><button id="st">Run speed test</button></div>
  <div id="stbody" class="small" aria-live="polite">Press the button to measure your internet speed. It takes about 30 seconds.</div>
  <div id="sthist" class="small" style="margin-top:8px"></div>
  <canvas id="sth" class="mini" role="img" aria-label="Bar chart of your last 8 speed tests" hidden></canvas>
</div>

<div class="card" style="margin-bottom:14px">
  <h2 id="ctitle">Last 30 days</h2>
  <canvas id="cd" role="img" aria-label="Bar chart of data used in the last 30 days"></canvas>
  <div class="small"><span class="down">■ download</span> &nbsp; <span class="up">■ upload</span></div>
</div>

<div class="card" style="margin-bottom:14px">
  <div class="row"><h2>Recent events</h2><button id="al" hidden>Turn on alerts</button></div>
  <div id="events" class="small"></div>
  <div id="outsum" class="small" style="margin-top:6px"></div>
</div>

<div class="card">
  <div class="row"><h2>Connected devices</h2><button id="sc">Scan network</button></div>
  <input id="q" type="search" placeholder="Search by name, model, IP or MAC" aria-label="Search devices" style="width:100%;margin-bottom:8px">
  <div class="wrap"><table><thead><tr><th>Device</th><th>IP address</th><th>MAC address</th><th>Status</th></tr></thead>
  <tbody id="devs"><tr><td colspan="4" class="small">Press Scan network to find who is connected.</td></tr></tbody></table></div>
</div>
<p class="small"><a href="/api/export.csv" download="wifi-usage.csv">Download daily usage history (CSV)</a></p>
</main>
<script nonce="__NONCE__">
const $=id=>document.getElementById(id);
const TOKEN="__TOKEN__";
const bytes=b=>{const u=['B','KB','MB','GB','TB'];let i=0;while(b>=1024&&i<4){b/=1024;i++}return b.toFixed(i?2:0)+' '+u[i]};
const mbps=b=>(b*8/1e6).toFixed(2)+' Mbps';
const css=n=>getComputedStyle(document.documentElement).getPropertyValue(n);
const reduceMotion=matchMedia('(prefers-reduced-motion: reduce)').matches;
let HIST=[];
let SCALE=125000;
function niceMax(v){if(!(v>0))return 125000;const p=Math.pow(10,Math.floor(Math.log10(v))),n=v/p;
  return (n<=1?1:n<=2?2:n<=5?5:10)*p}
const LIVE=[];            // every reading the stream sends: {t, down, up}
let WIN=300;              // how many seconds of it to show
function draw(){
  const c=$('g'),r=devicePixelRatio||1,w=c.clientWidth,H=c.clientHeight;
  if(!w||!H)return;
  c.width=w*r;c.height=H*r;const x=c.getContext('2d');x.scale(r,r);x.clearRect(0,0,w,H);
  const down=css('--down').trim(),up=css('--up').trim();
  const top=15,bottom=14,plot=H-top-bottom,now=Date.now()/1000;
  const pts=LIVE.filter(p=>p.t>now-WIN-2);
  let peak=0;pts.forEach(p=>{if(p.down>peak)peak=p.down;if(p.up>peak)peak=p.up});
  // a calm scale that steps up at once and eases back down, so the lines never jump
  const target=niceMax(peak*1.2);
  SCALE=peak*1.2>SCALE?target:SCALE+(target-SCALE)*0.12;
  x.font='600 10px Inter';x.textAlign='left';
  [0.25,0.5,0.75,1].forEach(f=>{const y=top+plot-plot*f;
    x.strokeStyle='rgba(18,18,18,.09)';x.lineWidth=1;x.beginPath();x.moveTo(0,y+.5);x.lineTo(w,y+.5);x.stroke();
    x.fillStyle='rgba(18,18,18,.32)';x.fillText(mbps(SCALE*f),2,y-3)});
  // time marks, so it reads as a moving window and not a fixed 60 seconds
  const ago=s=>s>=60?(s/60)+'m ago':s+'s ago';
  [[0,ago(WIN)],[w/2,ago(WIN/2)],[w,'now']].forEach(([px,label],i)=>{
    x.strokeStyle='rgba(18,18,18,.13)';x.lineWidth=1;x.beginPath();x.moveTo(px+.5,top);x.lineTo(px+.5,top+plot);x.stroke();
    x.fillStyle='rgba(18,18,18,.42)';x.textAlign=i===2?'right':'left';x.fillText(label,i===2?px-2:px+3,H-3)});
  x.textAlign='left';
  x.strokeStyle='rgba(18,18,18,.22)';x.beginPath();x.moveTo(0,top+plot+.5);x.lineTo(w,top+plot+.5);x.stroke();
  if(!pts.length){x.fillStyle=css('--mute');x.font='600 12px Inter';x.fillText('Waiting for the first reading...',6,top+plot/2);return}
  const xAt=t=>w-(now-t)/WIN*w;
  const yAt=v=>top+plot-Math.min(1,v/SCALE)*plot;
  const big=peak===Math.max(...pts.map(p=>p.down))?0:1;
  [['down',down],['up',up]].forEach(([k,col])=>{
    const line=()=>{x.beginPath();x.moveTo(xAt(pts[0].t),yAt(pts[0][k]));
      for(let i=1;i<pts.length-1;i++){const cx=(xAt(pts[i].t)+xAt(pts[i+1].t))/2,cy=(yAt(pts[i][k])+yAt(pts[i+1][k]))/2;
        x.quadraticCurveTo(xAt(pts[i].t),yAt(pts[i][k]),cx,cy)}
      if(pts.length>1)x.lineTo(xAt(pts[pts.length-1].t),yAt(pts[pts.length-1][k]))};
    line();x.lineTo(xAt(pts[pts.length-1].t),top+plot);x.lineTo(xAt(pts[0].t),top+plot);x.closePath();
    x.fillStyle=col+'1c';x.fill();
    line();x.lineWidth=2.5;x.strokeStyle=col;x.lineJoin='round';x.lineCap='round';x.stroke();
    if(peak>0){const py=yAt(peak);
      x.setLineDash([4,4]);x.strokeStyle=col+'77';x.lineWidth=1;
      x.beginPath();x.moveTo(0,py);x.lineTo(w,py);x.stroke();x.setLineDash([]);
      if(k===(big?'down':'up')){x.fillStyle=col;x.font='700 10px Inter';x.textAlign='right';
        x.fillText('peak '+mbps(peak),w-2,py-4);x.textAlign='left'}}
    const lastX=xAt(pts[pts.length-1].t),lastY=yAt(pts[pts.length-1][k]);
    const pulse=reduceMotion?0:Math.sin(performance.now()/260)*1.3;
    x.beginPath();x.arc(lastX,lastY,4.5+pulse,0,Math.PI*2);x.fillStyle=col;x.fill();
    x.beginPath();x.arc(lastX,lastY,8+pulse*1.6,0,Math.PI*2);x.strokeStyle=col+'66';x.lineWidth=1.5;x.stroke();
  });
}
document.querySelectorAll('.seg button').forEach(b=>b.onclick=()=>{
  WIN=+b.dataset.w;
  document.querySelectorAll('.seg button').forEach(o=>o.classList.toggle('on',o===b));
  $('gwin').textContent='streaming now, last '+(WIN>=60?WIN/60+' minute'+(WIN>60?'s':''):WIN+' seconds');
  draw();
});
// the readings arrive by themselves, once a second, pushed by the tool (no polling)
function liveOn(){
  if(window.__es)return;
  const es=window.__es=new EventSource('/api/stream');
  es.onmessage=e=>{
    const d=JSON.parse(e.data);
    LIVE.push(d);
    const cut=Date.now()/1000-960;
    while(LIVE.length&&LIVE[0].t<cut)LIVE.shift();
    $('dn').textContent=mbps(d.down);$('upn').textContent=mbps(d.up);
  };
  es.onerror=()=>{}; // EventSource reconnects on its own
}
let LAST=null,OPEN=null;
(function liveLoop(){draw();requestAnimationFrame(liveLoop)})();
liveOn();
async function tick(){
  try{
    const s=await (await fetch('/api/stats')).json();
    $('started').textContent=s.started;
    $('dn').textContent=mbps(s.rate.down);$('upn').textContent=mbps(s.rate.up);
    const two=v=>`<span class="down">↓ ${bytes(v[0])}</span><br><span class="up">↑ ${bytes(v[1])}</span>`;
    $('today').innerHTML=two(s.today);$('month').innerHTML=two(s.month);
    LAST=s;
    if(!LIVE.length&&s.history&&s.history.length){
      const t0=Date.now()/1000;
      s.history.forEach((p,i)=>LIVE.push({t:t0-(s.history.length-1-i),down:p[0],up:p[1]}));
    }
    if(OPEN)showDevice(OPEN);
    if(s.scan_time){$('ucount').textContent=s.online;$('utime').textContent='Scanned at '+s.scan_time+', repeats every minute';
      $('devs').innerHTML=s.devices.filter(fd).map(row).join('')}
    $('sthist').innerHTML=s.tests.slice().reverse().map(t=>`${t.t}: ${t.down.toFixed(1)} down, ${t.up.toFixed(1)} up, ${t.ping==null?'-':t.ping.toFixed(0)} ms ping`).join('<br>');
    stgraph(s.tests);
    bandsCard(s.bands);whoIsUsing(s);securityCard(s.security);connsCard(s.conns);
    const L=s.latency,w=s.wifi;
    $('ping').textContent=L&&L.avg!=null?L.avg.toFixed(0)+' ms':'-';
    const RP=s.router_ping;$('pingq').textContent=(!L||L.avg==null?'Checking...':L.avg<50?'Great':L.avg<100?'Good':'Slow')+(RP&&RP.avg!=null?' · Router '+RP.avg.toFixed(0)+' ms':'');
    $('jit').textContent=L?L.jitter.toFixed(0)+' ms':'-';
    $('loss').textContent=L?L.loss.toFixed(0)+'%':'-';
    $('sig').textContent=w?w.signal+'%':'N/A';
    $('ssid').textContent=w?w.ssid+(w.detail?' · '+w.detail:''):'Not available (wired, or this system does not share it)';
    const r=s.router,n=s.net;
    $('gwlink').hidden=!(n&&n.gateway);if(n&&n.gateway)$('gwlink').href='http://'+n.gateway;
    $('router').innerHTML=r.found?`<div style="margin-bottom:8px">${esc([r.vendor,r.model||r.name].filter(Boolean).join(' '))}${n?' at '+esc(n.gateway):''}${r.ext_ip?' · Internet IP '+esc(r.ext_ip):''}${r.uptime?' · Up '+dur(r.uptime):''}</div>`+(r.stats?`<div class="res"><div><span class="big down">↓ ${mbps(r.rate.down)}</span>Whole network</div><div><span class="big up">↑ ${mbps(r.rate.up)}</span>Whole network</div><div><span class="mid">${two(s.rtoday)}</span>Today</div><div><span class="mid">${two(s.rmonth)}</span>This month</div></div>`:'This router does not share usage numbers.'):`${n?'Router at '+esc(n.gateway)+'. ':''}No live router stats. To see speed and usage for everyone on the WiFi, turn on UPnP in the router settings.`;
    $('diag').hidden=!s.diag;if(s.diag){$('diag').textContent=s.diag.text;$('diag').className='card diag '+s.diag.level}
    const RL=s.router_login;
    if(!$('ru').dataset.set&&RL.user){$('ru').value=RL.user;$('ru').dataset.set=1}
    $('rlstat').innerHTML=RL.status==='ok'?(RL.found===0?'Logged in, but no device list was found on the router pages. Open the report below and send it to me.':'Logged in to your router'+(RL.method==='browser'?' with a real browser':'')+'. Device names and models now come from it.')+(RL.default?'<br><b>Your router still uses the default password (admin / admin). Anyone on your WiFi can open its settings. Change it in the router settings.</b>':''):RL.status==='fail'?esc(RL.msg):'Logging in to your router...';
    bars(s.chart.days);$('ctitle').textContent='Last 30 days ('+s.chart.source+')';
    $('events').innerHTML=s.events.length?s.events.map(e=>`${esc(e.t)}: ${esc(e.text)}`).join('<br>'):'Nothing yet. New devices and internet outages will show up here.';
    $('outsum').textContent=s.outages7.count?`Last 7 days: the internet stopped ${s.outages7.count} time${s.outages7.count>1?'s':''}, ${dur(s.outages7.seconds)} in total.`:'No internet outages in the last 7 days.';
    const ids=new Set(s.devices.filter(d=>d.online&&d.new).map(d=>d.id));
    if(seenNew)ids.forEach(id=>{if(!seenNew.has(id)){const d=s.devices.find(x=>x.id===id);notify('New device on your WiFi',(d.name!=='Unknown'?d.name:d.maker||d.mac)+' ('+d.ip+')')}});
    seenNew=ids;
    const P=s.router_profile;$('rprof').textContent=P&&(P.brand||P.model)?`Detected: ${[P.brand,P.model].filter(Boolean).join(' ')} (from ${P.evidence.join(', ')||'the login page'})${RL.status==='ok'?' · login: '+(RL.method==='browser'?'real browser':'direct'):''}`:'';
    const rbx=$('repbox');rbx.hidden=!RL.report;
    if(!rbx.hidden&&$('rep').textContent!==RL.report)$('rep').textContent=RL.report;
    $('sc').disabled=s.scanning;$('sc').textContent=s.scanning?'Scanning...':'Scan network';
    const t=s.speedtest;$('st').disabled=t.status==='running';
    if(t.status==='running')$('stbody').textContent=t.msg;
    if(t.status==='error')$('stbody').textContent='Could not run the test. '+t.msg;
    if(t.status==='done')$('stbody').innerHTML=`<div class="res"><div><span class="big down">↓ ${t.down.toFixed(2)}</span>Mbps</div><div><span class="big up">↑ ${t.up.toFixed(2)}</span>Mbps</div><div><span class="big">${t.ping==null?'-':t.ping.toFixed(0)}</span>ms ping</div></div>Server: ${esc(t.server)}. Tested at ${t.time}.${s.plan?` You got ${Math.round(t.down/s.plan*100)}% of your ${s.plan} Mbps plan.`:''}`;
  }catch(e){$('diag').hidden=false;$('diag').className='card diag bad';$('diag').textContent='Lost contact with WiFi Monitor. Is it still running on your computer?'}
}
const dur=t=>{const d=Math.floor(t/86400),h=Math.floor(t%86400/3600),m=Math.floor(t%3600/60);return (d?d+'d ':'')+h+'h '+m+'m'};
const esc=x=>String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const KIND={phone:'Phone',tablet:'Tablet',laptop:'Laptop',computer:'Computer',tv:'TV',printer:'Printer',speaker:'Speaker',iot:'Smart device',console:'Game console',camera:'Camera',watch:'Watch'};
const row=d=>{const n=d.nick||(d.name!=='Unknown'?d.name:(d.private?'Phone or laptop (private address)':d.maker?d.maker+' device':'Unknown device'));
  const sub=[d.model,d.maker&&!(d.model||'').includes(d.maker)?d.maker:'',d.nick&&d.name!=='Unknown'?d.name:''].filter(Boolean).join(' · ');
  return `<tr class="${d.online?'':'off'}" data-open="${esc(d.id)}"><td data-label="Device"><span><b>${esc(n)}</b>${d.me?'<span class="tag">You</span>':''}${d.gw?'<span class="tag">Router</span>':''}${KIND[d.kind]?'<span class="tag soft">'+KIND[d.kind]+'</span>':''}${d.new?'<span class="tag warn" title="Not seen in the first scan">New</span>':''}<button class="link" data-id="${d.id}" data-nick="${esc(d.nick)}">Rename</button>${sub?'<br><span class="small">'+esc(sub)+'</span>':''}</span></td><td data-label="IP address">${d.ip}</td><td data-label="MAC address">${d.mac}</td><td data-label="Status">${d.online?'Online'+(d.band?' · '+d.band:''):'Last seen '+esc(d.last)}</td></tr>`};
const post=(u,b)=>fetch(u,{method:'POST',headers:{'X-Token':TOKEN,'Content-Type':'application/json'},body:JSON.stringify(b||{})});
function bars(days){
  const c=$('cd'),r=devicePixelRatio||1,w=c.clientWidth,H=c.clientHeight;if(!w||!H)return;c.width=w*r;c.height=H*r;
  const x=c.getContext('2d');x.scale(r,r);x.clearRect(0,0,w,H);
  const down=css('--down').trim(),up=css('--up').trim(),mute=css('--mute').trim();
  const pad=18,plot=H-pad-13;
  const max=Math.max(1,...days.map(d=>d[1]+d[2])),bw=w/days.length;
  // one quiet gridline at half the biggest day, so the bars have a yardstick
  x.strokeStyle='rgba(18,18,18,.09)';x.lineWidth=1;x.beginPath();
  x.moveTo(0,pad+plot-plot/2+.5);x.lineTo(w,pad+plot-plot/2+.5);x.stroke();
  x.fillStyle='rgba(18,18,18,.32)';x.font='600 10px Inter';x.textAlign='left';
  x.fillText(bytes(max/2),2,pad+plot-plot/2-3);
  days.forEach((d,i)=>{const hd=d[1]/max*plot,hu=d[2]/max*plot;
    x.globalAlpha=i===days.length-1?1:.82;  // today stands out a little
    x.fillStyle=down;x.fillRect(i*bw+1,pad+plot-hd,bw-2,hd);
    x.fillStyle=up;x.fillRect(i*bw+1,pad+plot-hd-hu,bw-2,hu);
    x.globalAlpha=1});
  // the average day, so one big day is easy to judge
  const avg=days.reduce((s,d)=>s+d[1]+d[2],0)/days.length;
  if(avg>0){const y=pad+plot-avg/max*plot;
    x.setLineDash([5,4]);x.strokeStyle='rgba(18,18,18,.40)';x.lineWidth=1.2;
    x.beginPath();x.moveTo(0,y);x.lineTo(w,y);x.stroke();x.setLineDash([]);
    x.fillStyle=mute;x.font='700 10px Inter';x.textAlign='right';
    x.fillText('average '+bytes(avg),w-2,y-4)}
  x.fillStyle=mute;x.font='600 11px Inter';x.textAlign='left';
  x.fillText(days[0][0].slice(5),2,H-2);
  x.textAlign='right';x.fillText(days[days.length-1][0].slice(5),w-2,H-2);
  x.textAlign='left';x.fillStyle='rgba(18,18,18,.55)';x.font='700 10px Inter';
  x.fillText('Biggest day '+bytes(max),2,11);
}
function stgraph(tests){
  const c=$('sth');if(!c)return;
  const t=(tests||[]).slice(-8);c.hidden=!t.length;if(!t.length)return;
  const r=devicePixelRatio||1,w=c.clientWidth,H=c.clientHeight;if(!w||!H)return;
  c.width=w*r;c.height=H*r;const x=c.getContext('2d');x.scale(r,r);x.clearRect(0,0,w,H);
  const down=css('--down').trim(),up=css('--up').trim(),mute=css('--mute').trim();
  const pad=16,plot=H-pad-12,max=Math.max(1,...t.map(v=>v.down+v.up)),bw=w/t.length;
  t.forEach((v,i)=>{const hd=v.down/max*plot,hu=v.up/max*plot;
    x.fillStyle=down;x.fillRect(i*bw+bw*.2,pad+plot-hd,bw*.6,hd);
    x.fillStyle=up;x.fillRect(i*bw+bw*.2,pad+plot-hd-hu,bw*.6,hu)});
  const best=t.reduce((a,b)=>a.down>b.down?a:b);
  x.fillStyle=mute;x.font='600 10px Inter';x.textAlign='left';
  x.fillText('Best '+best.down.toFixed(1)+' Mbps',2,10);
  x.textAlign='right';x.fillText(t.length+' test'+(t.length>1?'s':'')+' · newest on the right',w-2,H-1);
  x.textAlign='left';
}
$('cp').onclick=async()=>{const t=$('rep').textContent;try{await navigator.clipboard.writeText(t);$('cp').textContent='Copied'}catch(e){const r=document.createRange();r.selectNodeContents($('rep'));getSelection().removeAllRanges();getSelection().addRange(r);$('cp').textContent='Press Ctrl+C to copy'}};
let seenNew=null;
const canNotify='Notification' in window&&window.isSecureContext;
const notify=(t,b)=>{if(canNotify&&Notification.permission==='granted')new Notification(t,{body:b})};
$('al').hidden=!canNotify||Notification.permission!=='default';
$('al').onclick=()=>Notification.requestPermission().then(()=>{$('al').hidden=true});
const PN={21:'FTP',22:'SSH',23:'Telnet',53:'DNS',80:'HTTP',139:'NetBIOS',443:'HTTPS',445:'SMB',554:'RTSP',1900:'UPnP',3389:'Remote Desktop',8080:'HTTP admin',8443:'HTTPS admin'};
function securityCard(x){
  if(!x)return;
  $('secscore').textContent=x.score+' / 100';
  $('secgrade').textContent=x.grade+' · checked at '+x.checked;
  $('seccheck').textContent=x.findings.length?x.findings.length+' to look at':'nothing to fix';
  const label=l=>l==='high'?'High':l==='medium'?'Medium':'Low';
  const rows=(x.findings||[]).map(f=>`<div class="finding"><b>${label(f.level)}</b><span>${esc(f.title)}<br><span class="small">${esc(f.advice)}</span></span></div>`);
  $('secbody').innerHTML=(rows.length?rows.join(''):'<div class="finding"><b>Good</b><span>No problems found on your network.</span></div>')
    +((x.good||[]).length?`<div style="margin-top:8px">✓ ${x.good.map(g=>esc(g)).join('<br>✓ ')}</div>`:'');
}
function connsCard(c){
  if(!c)return;
  $('connwhen').textContent=c.count+' open · '+c.when;
  if(c.note){$('conns').textContent=c.note;return}
  if(!c.list.length){$('conns').textContent='Nothing is talking to the internet right now.';return}
  $('conns').innerHTML=c.list.map(r=>`<div class="uband"><b>${esc(r.proc)}</b><span>${esc(r.host||r.ip)}${r.port?' : '+esc(r.port):''}</span><em>${r.n>1?r.n+'x':''}</em></div>`).join('')
    +'<div class="small" style="margin-top:8px">Only this computer can be seen this closely. Other devices show time online and, if your router reports it, data used.</div>';
}
function bandsCard(b){
  if(!b||!b.bands||!b.bands.length){$('bands').textContent='Not available (this computer is on a cable, or the system does not share it).';$('bandyou').textContent='';return}
  $('bandyou').textContent=b.you&&b.you.band?'You: '+b.you.band:'';
  $('bands').innerHTML=b.bands.map(x=>`<div class="uband"><b>${x.name}</b><span>${esc(x.ssid||'not visible from here')}</span><em>${x.signal!=null?x.signal+'%':'—'}${x.channel?' · ch '+x.channel:''}${x.here?' · you are here':''}</em></div>`).join('');
}
function whoIsUsing(s){
  const on=s.devices.filter(d=>d.online),rank=d=>d.me?0:d.gw?1:d.name!=='Unknown'?2:3;
  on.sort((a,b)=>rank(a)-rank(b)||String(a.ip).localeCompare(String(b.ip)));
  $('uusing').textContent=on.length;
  $('using').innerHTML=on.length?on.map(d=>{
    const n=d.nick||(d.name!=='Unknown'?d.name:(d.maker?d.maker+' device':'Unknown device'));
    const band=d.band||(d.me&&s.wifi?s.wifi.band:'')||'';
    const bits=[KIND[d.kind]||'',band,d.me?'this computer':d.gw?'router':''].filter(Boolean).join(' · ');
    return `<div class="user" data-open="${esc(d.id)}"><span class="dot"></span><b>${esc(n)}</b><span>${esc(d.ip)}</span><em>${esc(bits)}</em></div>`}).join('')
    :'Nobody is connected right now.';
}
const fd=d=>{const q=$('q').value.trim().toLowerCase();return !q||[d.nick,d.name,d.model,d.maker,d.ip,d.mac].join(' ').toLowerCase().includes(q)};
$('rb').onclick=async()=>{$('rlstat').textContent='Logging in...';const r=await post('/api/router_login',{user:$('ru').value,pass:$('rp').value||'admin'});$('rp').value='';if(r.status===403)$('rlstat').textContent='For safety, change the router login on the computer that runs this tool.'};
$('st').onclick=()=>post('/api/speedtest');
$('sc').onclick=()=>post('/api/scan');
$('devs').onclick=e=>{const b=e.target.closest('[data-id]');
  if(b){const n=prompt('Name for this device',b.dataset.nick);if(n!==null)post('/api/rename',{id:b.dataset.id,nick:n});return}
  const r=e.target.closest('[data-open]');if(r)showDevice(r.dataset.open)};
$('using').onclick=e=>{const r=e.target.closest('[data-open]');if(r)showDevice(r.dataset.open)};
$('dclose').onclick=()=>{OPEN=null;$('devcard').hidden=true};
function showDevice(id){
  const s=LAST;if(!s)return;
  const d=(s.devices||[]).find(x=>x.id===id);if(!d){OPEN=null;$('devcard').hidden=true;return}
  OPEN=id;$('devcard').hidden=false;
  const n=d.nick||(d.name!=='Unknown'?d.name:(d.maker?d.maker+' device':'Unknown device'));
  $('dtitle').textContent=n;
  const secs=(s.devtime||{})[d.id]||0,hrs=(s.presence||{})[d.id]||[];
  const band=d.band||(d.me&&s.wifi?s.wifi.band:'')||'not reported';
  const lines=[['Status',d.online?'Online now':'Last seen '+(d.last||'earlier')],
    ['IP address',d.ip],['MAC address',d.mac],
    ['Type',[d.model,d.maker].filter(Boolean).join(' · ')||KIND[d.kind]||'Unknown'],
    ['WiFi band',band],['Online today',secs?dur(secs).trim():'not seen yet today'],
    ['First seen',d.first||'today']];
  const op=(s.ports||{})[d.ip];
  lines.push(['Open ports',op?(op.length?op.map(p=>PN[p]||('port '+p)).join(', '):'none of the usual ones'):'not checked yet']);
  $('dbody').innerHTML=lines.map(([k,v])=>`<div class="uband"><b>${esc(k)}</b><span>${esc(v)}</span></div>`).join('');
  $('dnote').textContent=d.used?('Data used today, as your router reports it: '+bytes(d.used)):
    'Your router does not report how much each device used, so this shows how long it was online instead.';
  $('dports').onclick=()=>{$('dports').textContent='Checking...';post('/api/ports',{ip:d.ip});setTimeout(()=>$('dports').textContent='Check open ports',4000)};
  const c=$('dpres');c.hidden=!hrs.length;
  if(hrs.length){const r=devicePixelRatio||1,w=c.clientWidth,H=c.clientHeight;c.width=w*r;c.height=H*r;
    const x=c.getContext('2d');x.scale(r,r);x.clearRect(0,0,w,H);const bw=w/24;
    hrs.forEach((v,i)=>{x.fillStyle=v?css('--down').trim():'rgba(18,18,18,.12)';x.fillRect(i*bw+1,4,Math.max(2,bw-2),H-16)});
    x.fillStyle=css('--mute').trim();x.font='600 9px Inter';x.fillText('midnight',1,H-2);
    x.textAlign='right';x.fillText('now',w-1,H-2);x.textAlign='left'}
}
let busy=false;
async function loop(){if(document.hidden||busy)return;busy=true;await tick();busy=false}
setInterval(loop,1000);loop();document.addEventListener('visibilitychange',loop);
</script></body></html>"""


PAGE_TOKEN = secrets.token_urlsafe(24)  # the page must send this back, so no other site can
POST_TIMES = []  # when the last buttons were pressed, to stop a flood


class Handler(BaseHTTPRequestHandler):
    timeout = 15  # drop connections that stall

    def log_message(self, *a):
        pass

    def from_this_computer(self):
        info = net_info()
        return self.client_address[0] in ("127.0.0.1", "::1") or bool(info and self.client_address[0] == info["ip"])

    def reply(self, body, ctype="application/json", code=200, headers=()):
        nonce = secrets.token_urlsafe(16)
        if ctype.startswith("text/html"):  # the page gets a fresh nonce and the token for its own buttons
            body = body.replace("__NONCE__", nonce).replace("__TOKEN__", PAGE_TOKEN)
        data = body.encode()
        try:
            self.send_response(code)
            for k, v in (("Content-Type", ctype), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                         ("X-Frame-Options", "DENY"), *headers):
                self.send_header(k, v)
            if ctype.startswith("text/html"):
                # only our own script runs: a name or a router page cannot smuggle code into the dashboard
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; "
                                 "object-src 'none'; img-src 'self' data:; connect-src 'self'; "
                                 "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                                 "font-src 'self' https://fonts.gstatic.com; script-src 'nonce-" + nonce + "'")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def gate(self):
        """Blocks look-alike web pages and, if you set one, asks for the password."""
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        ok = host in ("localhost", socket.gethostname().lower())
        if not ok:
            try:
                ipaddress.ip_address(host)
                ok = True
            except ValueError:
                pass
        origin = self.headers.get("Origin")
        if origin and urllib.parse.urlparse(origin).netloc != self.headers.get("Host"):
            ok = False
        if not ok:
            self.reply("Blocked", "text/plain", 403)
            return False
        pw = SETTINGS["password"]
        if pw:
            try:
                given = base64.b64decode((self.headers.get("Authorization") or "")[6:]).decode().partition(":")[2]
            except ValueError:
                given = ""
            if not hmac.compare_digest(given.encode(), pw.encode()):
                time.sleep(1)  # slows down password guessing
                self.reply("Password needed", "text/plain", 401, [("WWW-Authenticate", 'Basic realm="WiFi Monitor"')])
                return False
        return True

    def stream(self):
        """Server-sent events: one reading every second, pushed, not polled."""
        try:
            self.send_response(200)
            for k, v in (("Content-Type", "text/event-stream; charset=utf-8"), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("X-Accel-Buffering", "no")):
                self.send_header(k, v)
            self.end_headers()
            while True:
                self.wfile.write(b"data: " + json.dumps(live_point()).encode() + b"\n\n")
                self.wfile.flush()
                time.sleep(1)
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            pass  # the page closed or reloaded

    def do_GET(self):
        if not self.gate():
            return
        path = self.path.split("?")[0]
        if path == "/api/stream":
            return self.stream()
        if path == "/api/stats":
            self.reply(json.dumps(snapshot()))
        elif path == "/api/health":
            self.reply(json.dumps({"ok": True, "version": __version__}))
        elif path == "/api/export.csv":
            out = io.StringIO()
            w = csv.writer(out)
            w.writerow(["date", "this_device_down_MB", "this_device_up_MB", "whole_network_down_MB", "whole_network_up_MB"])
            with lock:
                for k in sorted(set(db["daily"]) | set(db["rdaily"])):
                    a, b = db["daily"].get(k, [0, 0]), db["rdaily"].get(k, [0, 0])
                    w.writerow([k] + [round(x / 1e6, 1) for x in (*a, *b)])
            self.reply(out.getvalue(), "text/csv")
        else:
            self.reply(PAGE, "text/html; charset=utf-8")

    def do_POST(self):
        if not self.gate():
            return
        if not hmac.compare_digest(self.headers.get("X-Token") or "", PAGE_TOKEN):
            return self.reply(json.dumps({"error": "Blocked: this page did not send its token."}), code=403)
        now = time.time()
        POST_TIMES[:] = [t for t in POST_TIMES if now - t < 10]
        if len(POST_TIMES) >= 40:
            return self.reply(json.dumps({"error": "Too many requests, wait a moment."}), code=429)
        POST_TIMES.append(now)
        try:
            size = min(int(self.headers.get("Content-Length") or 0), 10000)
            body = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            body = {}
        path = self.path.split("?")[0]
        if path == "/api/scan":
            threading.Thread(target=scan, daemon=True).start()
        elif path == "/api/speedtest":
            with lock:
                busy = state["speedtest"]["status"] == "running"
                if not busy:
                    state["speedtest"] = {"status": "running", "msg": "Starting..."}
            if not busy:
                threading.Thread(target=run_speedtest, daemon=True).start()
        elif path == "/api/router_login":
            if not self.from_this_computer():  # the router password must not travel over the WiFi
                return self.reply(json.dumps({"error": "Change the router login on the computer that runs the tool."}), code=403)
            user, pw = str(body.get("user", ""))[:64], str(body.get("pass", ""))[:64]
            if user:
                ROUTER["user"], ROUTER["pass"] = user, pw
                save_router_login()
                RELOGIN.set()
        elif path == "/api/ports":
            ip = str(body.get("ip", ""))[:45]
            if not IP_RE.fullmatch(ip):
                return self.reply(json.dumps({"error": "Not an address."}), code=400)
            threading.Thread(target=lambda: state["ports"].__setitem__(ip, port_check(ip)), daemon=True).start()
        elif path == "/api/router_retry":
            RELOGIN.set()
        elif path == "/api/rename":
            with lock:
                rec = db["devices"].get(str(body.get("id")))
                if rec is not None:
                    rec["nick"] = re.sub(r"[\x00-\x1f\x7f]", "", str(body.get("nick", "")))[:40].strip()
                    save()
        self.reply("{}")


def main():
    ap = argparse.ArgumentParser(description="WiFi Monitor")
    ap.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 to open it on your phone too")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--password", default="", help="ask for this password in the browser")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    ap.add_argument("--router-user", help="router username (supply your own)")
    ap.add_argument("--router-pass", help="router password (supply your own)")
    ap.add_argument("--router-url", help="router address, for example http://192.168.1.1 (default: found automatically)")
    ap.add_argument("--debug", action="store_true", help="write router_debug.txt to help add support for your router")
    ap.add_argument("--plan-mbps", type=float, default=0, help="your plan speed, to compare speed tests with it")
    ap.add_argument("--auto-speedtest", type=float, default=0, help="run a speed test every N hours")
    ap.add_argument("--router-browser", choices=["auto", "off"], default="auto",
                    help="auto: use a real browser when the direct router login fails")
    ap.add_argument("--version", action="version", version=f"WiFi Monitor {__version__}")
    a = ap.parse_args()
    for port in range(a.port, a.port + 10):  # already running? just open it
        try:
            if json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1).read()).get("version"):
                print(f"WiFi Monitor is already running.  Open:  http://localhost:{port}")
                if not a.no_browser:
                    webbrowser.open(f"http://localhost:{port}")
                return
        except (OSError, ValueError):
            continue
    DEBUG["on"] = a.debug
    BROWSER["mode"] = a.router_browser
    try:
        handler = logging.handlers.RotatingFileHandler(Path(__file__).with_name("wifi_monitor.log"),
                                                       maxBytes=300_000, backupCount=2, encoding="utf-8")
    except OSError:
        handler = logging.StreamHandler()
    logging.basicConfig(level=logging.DEBUG if a.debug else logging.INFO, handlers=[handler],
                        format="%(asctime)s %(levelname)s %(message)s")
    SETTINGS["password"] = a.password
    load()
    load_router_login()
    for key, val in (("user", a.router_user), ("pass", a.router_pass), ("url", a.router_url)):
        if val:
            ROUTER[key] = val
    atexit.register(save)
    state["plan"] = a.plan_mbps
    try:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # saves your history when stopped
    except (ValueError, OSError):
        pass
    if a.auto_speedtest > 0:
        threading.Thread(target=supervise(lambda: auto_speedtest_loop(a.auto_speedtest)), daemon=True).start()
    for fn in (sampler, latency_loop, auto_scan, router_loop, router_clients_loop, conn_loop, security_loop, load_oui):
        threading.Thread(target=supervise(fn) if fn is not load_oui else fn, daemon=True).start()
    server = None
    for port in range(a.port, a.port + 10):  # if 8080 is busy, try the next ones
        try:
            server = ThreadingHTTPServer((a.host, port), Handler)
            break
        except OSError:
            continue
    if not server:
        sys.exit(f"Ports {a.port} to {a.port + 9} are busy. Try:  python wifi_monitor.py --port 9000")
    port = server.server_address[1]
    print(f"WiFi Monitor is running.  Open:  http://localhost:{port}")
    if a.host != "127.0.0.1":
        info = net_info()
        if info:
            print(f"On your phone (same WiFi):  http://{info['ip']}:{port}")
        if not a.password:
            print("Tip: add  --password SECRET  so other people on this WiFi cannot open it.")
    if not a.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(f"http://localhost:{port}")).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
