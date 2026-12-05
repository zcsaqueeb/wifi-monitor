"""Run:  python -m unittest discover -s tests -v"""
import base64, hashlib, json, re, socket, sys, threading, unittest, unittest.mock, urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import wifi_monitor as m

TABLE = """<html><body><a href="lan_status.asp">LAN</a><a href="/reboot.asp">Reboot</a>
<table><tr><th>Host name</th><th>IP</th><th>MAC</th><th>Type</th></tr>
<tr><td>Example-iPhone</td><td>192.168.1.23</td><td>AA:BB:CC:11:22:33</td><td>Wireless</td></tr>
<tr><td>DESKTOP-4F2K</td><td>192.168.1.31</td><td>aa-bb-cc-44-55-66</td><td>LAN</td></tr></table></body></html>"""
LOGIN_JS = ('<form action="javascript:submit();" id="loginform"><input type="hidden" name="csrf" value="tok">'
            '<input name="user"><input type="password" name="pwd"><input type="submit" name="loginBT" value="Login"></form>')
LOGIN = '<form action="/login" method="post"><input type="hidden" name="csrf" value="tok"><input name="user"><input type="password" name="pwd"></form><script>/* hex_md5 */</script>'


class Router(BaseHTTPRequestHandler):
    mode = "basic"  # or "form"
    hits = []

    def log_message(self, *a): pass

    def send(self, body, code=200, headers=()):
        b = body.encode(); self.send_response(code)
        for k, v in headers: self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def authed(self):
        if self.mode == "basic":
            return self.headers.get("Authorization") == "Basic " + base64.b64encode(b"admin:admin").decode()
        return "sid=1" in (self.headers.get("Cookie") or "")

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        want = "pwd=admin" if self.mode == "js" else "pwd=" + hashlib.md5(b"admin").hexdigest()
        good = want in body and "csrf=tok" in body
        self.send("ok", 200, [("Set-Cookie", "sid=1")] if good else [])

    def do_GET(self):
        self.hits.append(self.path)
        if not self.authed():
            return self.send("denied", 401) if self.mode == "basic" else self.send(LOGIN_JS if self.mode == "js" else LOGIN)
        self.send(TABLE if self.path == "/lan_status.asp" else TABLE.split("<table>")[0] + "</body></html>")


def serve(mode):
    Router.mode, Router.hits = mode, []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Router)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


class Parsing(unittest.TestCase):
    def test_table_json_and_script(self):
        t = m.extract_clients(TABLE)
        self.assertEqual([(c["name"], c["ip"], c["mac"]) for c in t],
                         [("Example-iPhone", "192.168.1.23", "aa:bb:cc:11:22:33"), ("DESKTOP-4F2K", "192.168.1.31", "aa:bb:cc:44:55:66")])
        j = m.extract_clients('[{"HostName":"Galaxy-S21","IPAddress":"192.168.1.5","MACAddress":"11:22:33:44:55:66"},{"HostName":"TV","IPAddress":"192.168.1.6","MACAddress":"11:22:33:44:55:77"}]')
        self.assertEqual([c["name"] for c in j], ["Galaxy-S21", "TV"])
        s = m.extract_clients('new USERDevice("Host.1","192.168.1.9","c8:11:22:33:44:55","LAN","Mi-Phone","Active");')
        self.assertEqual((s[0]["name"], s[0]["ip"]), ("Mi-Phone", "192.168.1.9"))

    def test_row_is_not_mixed_up_with_text_above_it(self):
        page = "<ul><li>Connected Devices</li><li>WiFi</li></ul><table><tr><th>Name</th></tr><tr><td>Example-iPhone</td><td>192.168.1.23</td><td>AA:BB:CC:11:22:33</td></tr></table>"
        self.assertEqual(m.extract_clients(page)[0]["name"], "Example-iPhone")

    def test_models_and_makers(self):
        self.assertEqual(m.guess("Galaxy-S21-Ultra"), ("Samsung Galaxy S21 Ultra", "phone"))
        self.assertEqual(m.guess("Example-iPhone"), ("iPhone", "phone"))
        self.assertEqual(m.guess("DESKTOP-4F2K")[1], "computer")
        self.assertEqual(m.tidy("SAMSUNG ELECTRONICS CO.,LTD"), "Samsung")
        self.assertEqual(m.tidy("Apple, Inc."), "Apple")
        i = m.identify("aa:bb:cc:11:22:33", {"host": "pc.lan"}, {"name": "Example-iPhone"})
        self.assertEqual((i["name"], i["model"], i["kind"]), ("Example-iPhone", "iPhone", "phone"))
        self.assertEqual(m.identify("aa:bb:cc:11:22:33", {"host": "tv.lan", "upnp": {"model": "OLED55", "maker": "LG Electronics"}}, {})["model"], "OLED55")

    def test_counters_and_macs(self):
        self.assertEqual(m.counter_delta(10, 2 ** 32 - 5), 15)
        self.assertEqual(m.norm_mac("a:B:c:d:e:f"), "0a:0b:0c:0d:0e:0f")


class RouterLogin(unittest.TestCase):
    def check(self, mode, user="admin", pw="admin"):
        srv, base = serve(mode)
        self.addCleanup(srv.shutdown)
        c = m.RouterClient(base, user, pw)
        return c, c.login()

    def test_basic_login_and_crawl(self):
        c, (ok, _) = self.check("basic")
        self.assertTrue(ok)
        got = c.clients(full=True)
        self.assertEqual(got["aa:bb:cc:11:22:33"]["name"], "Example-iPhone")
        self.assertFalse(any("reboot" in h for h in Router.hits), "must never open reboot pages")
        self.assertEqual(c.good, {"/lan_status.asp"})  # later rounds only fetch the page that works
        self.assertEqual(len(c.clients()), 2)

    def test_form_login_with_md5(self):
        c, (ok, _) = self.check("form")
        self.assertTrue(ok)
        self.assertEqual(len(c.clients(full=True)), 2)

    def test_a_form_that_submits_itself_with_javascript(self):
        c, (ok, msg) = self.check("js")
        self.assertTrue(ok, "\n".join(c.report))
        self.assertEqual(len(c.clients(full=True)), 2)

    def test_wrong_password(self):
        self.assertFalse(self.check("basic", pw="nope")[1][0])
        self.assertFalse(self.check("form", pw="nope")[1][0])


class Flow(BaseHTTPRequestHandler):
    kind, tok, posts = "", 0, 0

    def log_message(self, *a): pass

    def send(self, body, code=200, headers=()):
        b = body.encode(); self.send_response(code)
        for k, v in headers: self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def authed(self): return "sid=1" in (self.headers.get("Cookie") or "")

    def do_GET(self):
        p, k = self.path, self.kind
        if k == "referer":
            if p == "/": return self.send('<a href="lan.asp">LAN</a>' if self.authed() else '<meta http-equiv="refresh" content="0;url=login.html">')
            if p == "/login.html":
                Flow.tok += 1
                return self.send(f'<form action="formLogin" method="post"><input name="user"><input type="password" name="psd"><input type="hidden" name="t" value="{Flow.tok}"><input type="submit" name="go" value="Login"></form>')
            if p == "/lan.asp" and self.authed(): return self.send(TABLE)
        elif k == "huawei":
            if p == "/html/bbsp/common/GetLanUserDevInfo.asp" and self.authed():
                return self.send('new USERDevice("InternetGatewayDevice.LANDevice.1.Hosts.Host.1","192.168.1.6","c8:11:22:33:44:55","LAN","Mi-Phone","Active");')
            if p == "/": return self.send('<html><script>var u="/asp/GetRandCount.asp"; /* X_HW_Token */</script><input id="p" type="password"></html>')
        elif k == "rsa" and p == "/":
            return self.send('<form action="/go" method="post"><input name="u"><input type="password" name="p"><input type="hidden" name="tk" value="TOKVALUE99"></form><script>var e=new JSEncrypt();</script>')
        self.send("nothing", 404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        Flow.posts += 1
        ok = {"Set-Cookie": "sid=1; path=/"}
        if self.kind == "referer":
            good = (self.headers.get("Referer", "").endswith("/login.html") and "user=admin" in body and "psd=admin" in body
                    and f"t={Flow.tok}&" in body + "&" and "go=Login" in body)
            return self.send("ok", 200, ok.items()) if good else self.send("Invalid password", 200)
        if self.kind == "huawei":
            if self.path == "/asp/GetRandCount.asp": return self.send("\ufeffTOK123")
            good = "UserName=admin" in body and "PassWord=YWRtaW4%3D" in body and "TOK123" in body
            return self.send("ok", 200, ok.items()) if good else self.send("fail")
        self.send("Invalid username or password")


def flow(kind):
    Flow.kind, Flow.tok, Flow.posts = kind, 0, 0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Flow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


class RouterFlavours(unittest.TestCase):
    def run_login(self, kind, pw="admin"):
        srv, base = flow(kind)
        self.addCleanup(srv.shutdown)
        c = m.RouterClient(base, "admin", pw)
        return c, c.login()

    def test_login_page_behind_a_redirect_needing_referer_and_fresh_token(self):
        c, (ok, _) = self.run_login("referer")
        self.assertTrue(ok, c.report)
        self.assertEqual(c.clients(full=True)["aa:bb:cc:11:22:33"]["name"], "Example-iPhone")

    def test_huawei_style_token_and_base64(self):
        c, (ok, _) = self.run_login("huawei")
        self.assertTrue(ok, c.report)
        self.assertEqual(c.clients(full=True)["c8:11:22:33:44:55"]["name"], "Mi-Phone")

    def test_wrong_password_gives_report_without_secrets(self):
        c, (ok, msg) = self.run_login("referer", pw="wrong")
        self.assertFalse(ok)
        text = "\n".join(c.report)
        self.assertIn("login form", text)
        self.assertNotIn("wrong", text)
        self.assertEqual(Flow.posts, 1)  # one try only, so the router does not lock you out

    def test_encrypted_login_is_reported_not_hammered(self):
        c, (ok, msg) = self.run_login("rsa")
        self.assertFalse(ok)
        self.assertIn("RSA", msg)
        self.assertNotIn("TOKVALUE99", "\n".join(c.report))
        self.assertEqual(Flow.posts, 1)


def can_browse():
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            m.browser_launcher(pw).close()
        return True
    except Exception:
        return False


class JsRouter(BaseHTTPRequestHandler):
    """A router whose login is scrambled by JavaScript and whose device list only appears after clicking a menu."""
    hits = []

    def log_message(self, *a): pass

    def send(self, body, code=200, headers=()):
        b = body.encode(); self.send_response(code)
        for k, v in headers: self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def authed(self): return "sid=9" in (self.headers.get("Cookie") or "")

    def do_GET(self):
        self.hits.append(self.path)
        if self.path == "/":
            if self.authed():
                return self.send("<html><body><ul><li onclick=\"show('dev')\">Connected Devices</li><li onclick=\"show('rb')\">Reboot</li></ul><div id=c></div>"
                                 "<script>async function show(x){const r=await fetch('/api/'+x);document.getElementById('c').innerHTML=await r.text()}</script></body></html>")
            return self.send("<html><head><title>Home Gateway HG8145V5</title></head><body><input id=u type=text><input id=p type=password>"
                             "<button onclick=\"go()\">Log In</button><script>async function go(){const k=btoa(document.getElementById('p').value).split('').reverse().join('')+'#T0K';"
                             "await fetch('/auth',{method:'POST',body:JSON.stringify({u:document.getElementById('u').value,k:k})});location.reload()}</script></body></html>")
        if self.path == "/api/dev" and self.authed():
            return self.send("<table><tr><td>Example-iPhone</td><td>192.168.1.23</td><td>AA:BB:CC:11:22:33</td></tr></table>")
        self.send("nope", 404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        good = body["u"] == "admin" and body["k"] == base64.b64encode(b"admin").decode()[::-1] + "#T0K"
        self.send("ok", 200, [("Set-Cookie", "sid=9; path=/")] if good else [])


class BrowserMode(unittest.TestCase):
    def setUp(self):
        JsRouter.hits = []
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), JsRouter)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def test_direct_login_cannot_but_detection_still_works(self):
        c = m.RouterClient(self.base, "admin", "admin")
        self.assertFalse(c.login()[0])
        self.assertEqual((c.profile["brand"], c.profile["model"]), ("Huawei", "HG8145V5"))

    @unittest.skipUnless(can_browse(), "no browser available (install Edge or Chrome, and: pip install playwright)")
    def test_real_browser_logs_in_and_finds_devices(self):
        ok, msg, clients, notes = m.browser_fetch(self.base, "admin", "admin")
        self.assertTrue(ok, notes)
        self.assertEqual(clients["aa:bb:cc:11:22:33"]["name"], "Example-iPhone")
        self.assertNotIn("/api/rb", JsRouter.hits, "must never click Reboot")
        self.assertFalse(m.browser_fetch(self.base, "admin", "wrong")[0])

    def test_profile_combines_upnp_and_maker(self):
        m.state["router"] = {"found": True, "vendor": "ZTE Corporation", "model": "F670L"}
        c = m.RouterClient(self.base, "a", "b")
        prof = m.build_profile(c, None, "api")
        self.assertEqual((prof["brand"], prof["model"], prof["evidence"]), ("ZTE", "F670L", ["UPnP"]))
        m.state["router"] = {"found": False}


class Security(unittest.TestCase):
    """The careful-look-around check, the port check and the connection list."""

    def setUp(self):
        self.keep = {"rl": dict(m.state["router_login"]), "prof": m.state["router_profile"],
                     "ports": dict(m.state["ports"]), "devs": list(m.state["devices"]),
                     "wifi": m.state["wifi"], "changed": m.state["gw_mac_changed"]}

    def tearDown(self):
        with m.lock:
            m.state["router_login"].update(self.keep["rl"])
            m.state["router_profile"] = self.keep["prof"]
            m.state["ports"] = self.keep["ports"]
            m.state["devices"] = self.keep["devs"]
            m.state["wifi"] = self.keep["wifi"]
            m.state["gw_mac_changed"] = self.keep["changed"]

    def test_the_factory_login_and_a_changed_router_address_are_flagged(self):
        with m.lock:
            m.state["router_login"].update(status="ok", default=True, method="api")
            m.state["router_profile"] = {"brand": "Huawei", "url": "http://192.168.1.1"}
            m.state["ports"] = {"192.168.1.44": [23, 80]}
            m.state["devices"] = []
            m.state["wifi"] = {"ssid": "Example-WiFi"}
            m.state["gw_mac_changed"] = "aa:bb:cc:00:00:01 -> 11:22:33:44:55:66"
        got = m.security_report()
        titles = " ".join(f["title"] for f in got["findings"])
        self.assertIn("factory admin/admin login", titles)
        self.assertIn("hardware address changed", titles)
        self.assertIn("Telnet", titles)
        self.assertEqual(got["grade"], "Needs attention")
        self.assertLess(got["score"], 50)

    def test_a_clean_network_scores_full_marks(self):
        with m.lock:
            m.state["router_login"].update(status="ok", default=False, method="api")
            m.state["router_profile"] = {"brand": "Huawei", "url": "http://192.168.1.1"}
            m.state["ports"] = {}
            m.state["devices"] = []
            m.state["wifi"] = {"ssid": "Example-WiFi"}
            m.state["gw_mac_changed"] = ""
        got = m.security_report()
        self.assertEqual(got["score"], 85)  # plain-HTTP admin page is the only note left
        self.assertEqual(got["grade"], "Good")
        self.assertTrue(got["good"])

    def test_port_check_finds_the_open_one(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        try:
            self.assertEqual(m.port_check("127.0.0.1", ports=[port, 65001], wait=0.4), [port])
        finally:
            srv.close()

    def test_this_computer_shows_which_program_is_talking(self):
        nets = ("  TCP    192.168.1.31:50312     142.250.183.78:443     ESTABLISHED     4520\n"
                "  TCP    192.168.1.31:50313     142.250.183.78:443     ESTABLISHED     4520\n"
                "  TCP    127.0.0.1:8080         127.0.0.1:5555        ESTABLISHED     900\n"
                "  UDP    0.0.0.0:5353           *:*                                    1234\n")
        tasks = '"chrome.exe","4520","Console","1","120,000 K"\n"svchost.exe","1234","Services","0","9,000 K"\n'
        m.DNS_CACHE["142.250.183.78"] = "example.invalid"
        with unittest.mock.patch("platform.system", return_value="Windows"), \
                unittest.mock.patch.object(m, "run", side_effect=lambda cmd, timeout=4: tasks if cmd[0] == "tasklist" else nets):
            got = m.local_connections()
        self.assertEqual(got["count"], 2)  # localhost and the listening socket are ignored
        self.assertEqual(got["list"][0]["proc"], "chrome.exe")
        self.assertEqual((got["list"][0]["ip"], got["list"][0]["port"], got["list"][0]["n"]),
                         ("142.250.183.78", "443", 2))


class Server(unittest.TestCase):
    def setUp(self):
        m.SETTINGS["password"] = ""
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), m.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.addCleanup(self.srv.shutdown)

    def req(self, path, headers=None, data=None):
        try:
            r = urllib.request.urlopen(urllib.request.Request(self.base + path, data, headers or {}), timeout=5)
            return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, ""

    def test_pages_and_security(self):
        self.assertEqual(self.req("/")[0], 200)
        self.assertTrue(json.loads(self.req("/api/health")[1])["ok"])
        page = self.req("/")[1]
        self.assertIn("scrollbar-width:none", page)
        self.assertIn("::-webkit-scrollbar", page)
        self.assertIn("@media(max-width:400px)", page)
        self.assertIn('id="sth"', page)
        self.assertIn("<h2>Live</h2>", page)
        self.assertNotIn("Last 60 seconds", page)
        self.assertIn('id="bands"', page)
        self.assertIn('id="using"', page)
        self.assertIn('id="uusing"', page)
        self.assertIn('id="devcard"', page)
        self.assertIn('nonce="', page)
        self.assertNotIn("__NONCE__", page)
        self.assertIn("const TOKEN=", page)
        self.assertNotIn("__TOKEN__", page)
        self.assertIn("data-w=\"900\"", page)
        self.assertIn('id="secscore"', page)
        self.assertIn('id="conns"', page)
        self.assertIn('id="dports"', page)
        stats = json.loads(self.req("/api/stats")[1])
        self.assertNotIn("router_clients", stats)
        self.assertNotIn("pass", json.dumps(stats["router_login"]))
        self.assertEqual(self.req("/api/stats", {"Host": "evil.example.com"})[0], 403)
        self.assertEqual(self.req("/api/scan", {"Origin": "http://evil.example.com"}, b"{}")[0], 403)
        m.SETTINGS["password"] = "pw"
        self.assertEqual(self.req("/api/stats")[0], 401)
        self.assertEqual(self.req("/api/stats", {"Authorization": "Basic " + base64.b64encode(b"u:pw").decode()})[0], 200)



class History(unittest.TestCase):
    def setUp(self):
        m.db["outages"], m.db["events"] = [], []
        m.OUT.update(first=None, fails=0, since=None, last=0)

    def test_outage_is_recorded_with_cause(self):
        t = 1000.0
        m.track_outage(True, True, now=t)
        for i in (1, 2, 3):
            m.track_outage(False, True, now=t + 10 * i)
        m.track_outage(True, True, now=t + 40)
        self.assertEqual(len(m.db["outages"]), 1)
        self.assertIn("provider", m.db["events"][-1]["text"])
        self.assertEqual(m.fmt_dur(30), "30 s")

    def test_sleeping_computer_is_not_an_outage(self):
        t = 1000.0
        m.track_outage(True, True, now=t)
        m.track_outage(False, True, now=t + 10)
        m.track_outage(False, True, now=t + 500)  # long gap: the computer slept
        m.track_outage(True, True, now=t + 510)
        self.assertEqual(m.db["outages"], [])

    def test_dashboard_data(self):
        snap = m.snapshot()
        self.assertEqual(len(snap["chart"]["days"]), 30)
        self.assertIn("outages7", snap)


# ---------- routers whose login page scrambles the password itself ----------
PUB = ("-----BEGIN PUBLIC KEY-----MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCzTC4y6irKnY4PyamfNnPE75cvVxvr2RhrMQtL0Wlrg7YaAoXAvG9KHonrEicbs16YstBfk6cM+TSb6SAGqHny4z4ecA/xxR2nSfr9R6YDWs0hpTYGxuiZuGukJN1u767/Z+XMYv56uM3KFeTi3vNkWgybGLZXFSxOhuVZVEWocQIDAQAB-----END PUBLIC KEY-----")
N = 0xb34c2e32ea2aca9d8e0fc9a99f3673c4ef972f571bebd9186b310b4bd1696b83b61a0285c0bc6f4a1e89eb12271bb35e98b2d05f93a70cf9349be92006a879f2e33e1e700ff1c51da749fafd47a6035acd21a53606c6e899b86ba424dd6eefaeff67e5cc62fe7ab8cdca15e4e2def3645a0c9b18b657152c4e86e5595445a871
D = 0x3f44c490a6dd0ebe6620e01280e2201c0047a326e3ed67a01c43242f4ee81a4e51f5ffa9df071f66523c6cbced1bf3419034991f00e553c8a46dd7e7bb31bc460801f501931a60a43b39a8234ce08e2fe67c03c7e34146ee398dace4fbfa4767c0b86b9b07b5dd68aec8c92adb39e60d1bbcf83b153f1b9d90d00537414896a1


class Crypto(unittest.TestCase):
    def test_aes_matches_the_published_test_vector(self):
        key = bytes(range(16))
        self.assertEqual(m.aes_cbc(bytes.fromhex("00112233445566778899aabbccddeeff"), key, bytes(16)).hex(),
                         "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_aes_pads_with_zeros_like_the_page_does(self):
        self.assertEqual(len(m.aes_cbc(b"abc", bytes(16), bytes(16))), 16)
        self.assertEqual(len(m.aes_cbc(b"x" * 32, bytes(16), bytes(16))), 32)

    def test_the_public_key_is_read_from_pem_base64_and_scripts(self):
        self.assertEqual(m.rsa_key(PUB), (N, 65537))
        self.assertEqual(m.rsa_key(PUB.replace("\n", "")), (N, 65537))
        self.assertEqual(m.rsa_key('var pubkey = "%s";' % PUB), (N, 65537))
        self.assertIsNone(m.rsa_key("<script>var e = new JSEncrypt();</script>"))

    def test_rsa_uses_the_padding_the_pages_use(self):
        c = m.rsa_encrypt(b"hello", N, 65537)
        em = pow(int.from_bytes(c, "big"), D, N).to_bytes((N.bit_length() + 7) // 8, "big")
        self.assertEqual(em[:2], b"\x00\x02")
        self.assertEqual(em[em.index(b"\x00", 2) + 1:], b"hello")

    def test_base64_flavours(self):
        self.assertEqual(m.b64url(b"\xfb\xff"), "-_8")
        self.assertEqual(m.b64url_escape("a+b/c=="), "a-b_c..")


IFACE = """
    Name                   : Wi-Fi
    SSID                   : Example-WiFi-5G
    Radio type             : 802.11ax
    Channel                : 44
    Signal                 : 78%
    Receive rate (Mbps)    : 866
"""
NETS = """
SSID 1 : Example-WiFi
    Network type            : Infrastructure
    BSSID 1                 : aa:bb:cc:00:00:01
         Signal             : 62%
         Channel            : 6

SSID 2 : Example-WiFi-5G
    Network type            : Infrastructure
    BSSID 1                 : aa:bb:cc:00:00:02
         Signal             : 78%
         Channel            : 44
"""


class Bands(unittest.TestCase):
    def test_a_channel_number_says_which_band(self):
        self.assertEqual(m.band_of(6), "2.4 GHz")
        self.assertEqual(m.band_of("44"), "5 GHz")
        self.assertEqual(m.band_of(233), "6 GHz")
        self.assertEqual(m.band_of(""), "")

    def test_band_words_from_router_tables(self):
        self.assertEqual(m.band_word("2.4G"), "2.4 GHz")
        self.assertEqual(m.band_word("5 GHz"), "5 GHz")
        self.assertEqual(m.band_word("wireless"), "")

    def test_one_network_on_two_bands(self):
        self.assertEqual(m.base_name("Example-WiFi-5G"), "example-wifi")
        self.assertEqual(m.base_name("Example-WiFi_2.4G"), "example-wifi")
        self.assertEqual(m.base_name("Example-WiFi"), "example-wifi")

    def test_both_bands_are_found_on_windows(self):
        m.WIFI_BANDS.update(at=0, data=None)
        self.addCleanup(m.WIFI_BANDS.update, at=0, data=None)
        with unittest.mock.patch("platform.system", return_value="Windows"), \
                unittest.mock.patch.object(m, "run", side_effect=lambda cmd, timeout=4: IFACE if "interfaces" in cmd else NETS):
            b = m.wifi_bands()
        self.assertEqual([x["name"] for x in b["bands"]], ["2.4 GHz", "5 GHz"])
        two, five = b["bands"]
        self.assertEqual((two["ssid"], two["signal"], two["channel"], two["here"]), ("Example-WiFi", 62, "6", False))
        self.assertEqual((five["ssid"], five["signal"], five["channel"], five["here"]), ("Example-WiFi-5G", 78, "44", True))
        self.assertEqual(b["you"]["band"], "5 GHz")

    def test_nothing_to_show_is_not_an_error(self):
        m.WIFI_BANDS.update(at=0, data=None)
        self.addCleanup(m.WIFI_BANDS.update, at=0, data=None)
        with unittest.mock.patch("platform.system", return_value="Windows"), \
                unittest.mock.patch.object(m, "run", return_value=""):
            self.assertEqual(m.wifi_bands(), {"you": {}, "bands": []})

    def test_a_router_that_says_which_band_a_device_is_on(self):
        got = m.extract_clients("<table><tr><td>aa:bb:cc:11:22:33</td><td>192.168.1.5</td><td>Pixel</td><td>5G</td></tr></table>")
        self.assertEqual(got[0]["band"], "5 GHz")


class Dashboard(unittest.TestCase):
    """The page and its buttons, over real HTTP."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), m.Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def post(self, path, body=None, token=None):
        req = urllib.request.Request(self.base + path, data=json.dumps(body or {}).encode(), method="POST")
        if token:
            req.add_header("X-Token", token)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_the_page_carries_a_token_and_a_nonce(self):
        with urllib.request.urlopen(self.base + "/", timeout=5) as r:
            page, csp = r.read().decode(), r.headers.get("Content-Security-Policy", "")
        nonce = re.search(r"script-src 'nonce-([^']+)'", csp).group(1)
        self.assertIn(f'nonce="{nonce}"', page)
        self.assertNotIn("__TOKEN__", page)
        for rule in ("frame-ancestors 'none'", "object-src 'none'", "form-action 'none'"):
            self.assertIn(rule, csp)

    def test_a_button_press_needs_the_token(self):
        self.assertEqual(self.post("/api/rename", {"id": "x", "nick": "y"}), 403)
        self.assertEqual(self.post("/api/rename", {"id": "x", "nick": "y"}, m.PAGE_TOKEN), 200)

    def test_a_device_name_cannot_carry_control_characters(self):
        key = "test|de:ad:be:ef:00:01"
        with m.lock:
            m.db["devices"][key] = {"first": "2026-01-01 00:00", "net": "test"}
        try:
            self.assertEqual(self.post("/api/rename", {"id": key, "nick": "Bad\x00\x1bName"}, m.PAGE_TOKEN), 200)
            with m.lock:
                self.assertEqual(m.db["devices"][key]["nick"], "BadName")
        finally:
            with m.lock:
                m.db["devices"].pop(key, None)

    def test_the_live_stream_pushes_readings(self):
        with urllib.request.urlopen(self.base + "/api/stream", timeout=8) as r:
            self.assertTrue(r.headers.get("Content-Type").startswith("text/event-stream"))
            line = r.readline().decode()
        self.assertTrue(line.startswith("data: "))
        self.assertEqual(set(json.loads(line[6:])), {"t", "down", "up", "online"})

    def test_the_dashboard_carries_per_device_time_and_presence(self):
        day = m.date.today().isoformat()
        with m.lock:
            m.db["devtime"][day] = {"a|b": 120}
            m.db["presence"]["a|b"] = {"day": day, "hours": [1] + [0] * 23}
        try:
            s = m.snapshot()
            self.assertEqual(s["devtime"]["a|b"], 120)
            self.assertEqual(s["presence"]["a|b"][0], 1)
        finally:
            with m.lock:
                m.db["devtime"].pop(day, None)
                m.db["presence"].pop("a|b", None)


class Gpon(BaseHTTPRequestHandler):
    """A fibre ONT like the one in the report: the page seals the whole login form with AES, and
    the AES key travels inside an RSA envelope. It also never finishes loading, like the real thing."""
    posts, forms = [], []

    def log_message(self, *a): pass

    def send(self, body, code=200, headers=()):
        b = body.encode(); self.send_response(code)
        for k, v in headers: self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def authed(self): return "sid=1" in (self.headers.get("Cookie") or "")

    def do_GET(self):
        if self.authed():
            return self.send(TABLE)
        self.send('<html><head><title>GPON Home Gateway</title></head><body>'
                  '<form method="post" action="javascript:submit();" id="loginform">'
                  '<input type="text" name="name" id="username"><input type="password" name="pswd" id="password">'
                  '<input type="submit" name="loginBT" value="Login"></form>'
                  '<script src="js_glb/jsencrypt.min.js"></script>'
                  '<script>var token = "TOK12345"; var nonce = "NONCE67890"; var pubkey = "%s";</script>'
                  '</body></html>' % PUB)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        Gpon.posts.append((self.path, body))
        q = dict(urllib.parse.parse_qsl(body))
        good = q.get("encrypted") == "1" and q.get("ct") and q.get("ck")
        if good:  # open the envelope the way the router's own page does
            ck = base64.b64decode(q["ck"].replace("-", "+").replace("_", "/").replace(".", "="))
            em = pow(int.from_bytes(ck, "big"), D, N).to_bytes((N.bit_length() + 7) // 8, "big")
            info = em[em.index(b"\x00", 2) + 1:].decode()
            k, iv = [base64.b64decode(x) for x in info.split(" ")]
            ct = base64.urlsafe_b64decode(q["ct"] + "=" * (-len(q["ct"]) % 4))
            good = len(k) == 16 and len(iv) == 16 and len(ct) % 16 == 0
            good = good and "password=admin&" in (Gpon.forms[-1] if Gpon.forms else "")
        self.send("ok" if good else '{"success":false}', 200, [("Set-Cookie", "sid=1; path=/")] if good else [])


class EncryptedLogin(unittest.TestCase):
    def setUp(self):
        Gpon.posts, Gpon.forms = [], []
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Gpon)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        real = m.aes_cbc
        m.aes_cbc = lambda data, key, iv: (Gpon.forms.append(data.decode()), real(data, key, iv))[1]
        self.addCleanup(setattr, m, "aes_cbc", real)

    def test_the_gpon_router_is_recognised(self):
        c = m.RouterClient(self.base, "admin", "admin")
        c.login()
        self.assertEqual((c.profile["brand"], c.profile["model"]), ("Huawei", "GPON Home Gateway"))

    def test_encrypted_login_works_and_the_form_is_the_right_one(self):
        c = m.RouterClient(self.base, "admin", "admin")
        ok, msg = c.login()
        self.assertTrue(ok, "\n".join(c.report))
        self.assertEqual(Gpon.posts[0][0], "/login.cgi")
        form = Gpon.forms[0]
        self.assertIn("&username=admin&password=admin&csrf_token=TOK12345&nonce=NONCE67890&enckey=", form)
        self.assertRegex(form, r"&enciv=[A-Za-z0-9.\-_]+$")
        self.assertIn("encrypted=1&ct=", Gpon.posts[0][1])
        self.assertEqual(len(c.clients()), 2)

    def test_a_wrong_password_is_tried_once_and_reported(self):
        c = m.RouterClient(self.base, "admin", "wrong")
        ok, msg = c.login()
        self.assertFalse(ok)
        self.assertIn("RSA", msg)
        self.assertEqual(len(Gpon.posts), 1)  # never hammer the router
        self.assertNotIn("wrong", "\n".join(c.report))  # the password never lands in the report


if __name__ == "__main__":
    unittest.main()
