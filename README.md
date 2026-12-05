# WiFi Monitor 4.7

A dashboard for your WiFi that works with **any router and any WiFi**. It shows live speed, data used, who is connected, connection quality, and, if your router allows it, speed and usage for the **whole network**.

It runs on your own computer and opens in your browser. Nothing is sent anywhere except the speed test.

## Features

| Feature | What it shows |
|---|---|
| Live speed | Download and upload speed right now, with a 60 second graph |
| Data used | Today and this month for this computer, saved between runs, with CSV export |
| **Your router** | Router brand and model, the router page link, and **speed and usage for everyone on the WiFi** (needs UPnP, see below) |
| **Outage log** | Every time the internet stopped, for how long, and whether the cause was your WiFi/router or your provider. Handy proof for a complaint |
| **Alerts** | A line in Recent events, and a browser notification, when a new device joins your WiFi |
| **30-day chart** | Data used per day for the last month (whole network if your router shares it, otherwise this computer) |
| Connection check | Says in plain words if a problem is your WiFi, your router or your internet |
| Connection quality | Ping, jitter, packet loss, router ping, WiFi name, signal, channel and link speed |
| **Users on WiFi** | Every connected device with its **name, model and maker** (for example *Example-iPhone, iPhone, Apple*), IP, MAC, Rename, New tag and last seen |
| **Router login** | Can log in to a supported router using credentials you provide locally; router discovery and other monitoring features can work without router login |
| Speed test | Built in, nothing to install. Keeps your last 8 results. Can run by itself every few hours and compare with your plan |
| Search | Find a device by name, model, IP or MAC |
| Responsive page | Phone, tablet and desktop, with no scrollbars anywhere. The page follows your device |

## Works with any router

The tool finds your router and network by itself. No setup, no router password.

- **Any brand:** Airtel, Jio, BSNL, ACT, TP-Link, Tenda, Nokia, Huawei, ZTE, D-Link, Netgear, Asus and more.
- **Any network size:** it reads your real network range instead of assuming `192.168.1.x`.
- **Whole-network speed and usage** uses UPnP, which most routers support. If the Your router card says no live stats, turn on **UPnP** in the router settings (usually at `192.168.1.1`, then Advanced or Network). Some ISP routers do not offer it. The rest of the tool still works.

## Router detection and browser mode

The tool works out **which router you have** by itself and shows it in the Your router card, for example *Detected: Huawei HG8145V5 (from login page, UPnP, MAC maker)*. It combines three clues: the router's login page, its UPnP description and the maker of its MAC address.

It then logs in with the best method it has:

1. **Direct login:** password prompts, login forms behind redirects, tokens, Referer checks, MD5, Base64 and SHA-256 passwords, and the Huawei token login.
2. **Browser mode:** if the direct login fails, the tool opens your router page in a hidden browser, types the username and password into the boxes, presses the login button and opens the menu items that look like device lists (it never clicks reboot, reset, save, upgrade or delete). Because it is a real browser, it works even when the router scrambles the password with JavaScript. It waits patiently for slow router pages, including ones that never finish loading.

Browser mode needs the `playwright` package, which `run.bat` and `run.sh` install for you (`pip install playwright`). It uses the **Edge or Chrome that is already on your computer**, so there is nothing big to download. On a Mac or Linux computer without Chrome, install it first. Use `--router-browser off` to turn browser mode off. The hidden browser runs about every 5 minutes, only when the direct login does not work.

## Router login and device names

The tool logs in to your router's own web page **by itself** and reads its list of connected devices, so you do not need to open `http://192.168.1.1/` in a browser.

- Router credentials are **not hard-coded**. Enter the username and password for your own router in the **Router login** box and press **Connect to router**. Credentials are saved locally in `router_login.json`; this file is excluded from Git by `.gitignore`. Never commit it. Use a unique router password, not a factory default.
- You can also start with `--router-user NAME --router-pass PASSWORD`, and `--router-url http://192.168.0.1` if the router is not found automatically.
- Names and models come from several places, best first: the router, Windows network names, smart TVs and printers that announce themselves, and the device name (for example `Galaxy-S21` becomes *Samsung Galaxy S21*). The maker comes from the MAC address using the public IEEE list, downloaded once (about 4 MB) and kept as `oui.csv`.
- **Phones with a private WiFi address** hide their maker. Their name still shows if the router knows it. Otherwise use **Rename**.
- **Safety:** the tool only reads pages. It never opens pages for reboot, reset, upgrade, delete or save. If the login fails it waits 30 minutes before trying again, so your router does not lock you out. Press **Connect to router** to try sooner.
- **If the login fails:** the tool already tried browser mode if it is installed. open **Login report** under the Router login box (it also saves `router_debug.txt`), press **Copy report**, and send it to me with your router model. It lists the page title, the login form with every value removed, and what happened on each try. It never contains your password, tokens or device names. With it I can add your exact router.
- **What the login can do now:** password prompts, login forms behind a redirect, forms that need a token or a Referer, passwords scrambled with MD5, Base64 or SHA-256 (only when the page itself uses them), the Huawei token login, and the **encrypted login that fibre and GPON routers use** (RSA + AES), done in plain Python so nothing extra has to be installed. It tries each method once and then waits 30 minutes, so it will not lock you out.
- **GPON and fibre routers (RSA + AES login):** the tool reads the router's own public key from its login page, seals the form with a random AES key, wraps that key in RSA and posts it to `/login.cgi`, exactly as the page does. Tested against a router that behaves like the GPON Home Gateway in the 4.3 report. If yours still says no, open the login report and send it to me: it now lists whether the public key was found.
- **Older note:** if it says the router uses a login this tool cannot do: some routers scramble the password inside the browser. Start the tool with `--debug`, wait a minute, and send me `router_debug.txt` with your router model. It contains page titles and form field names, no passwords or device names.
- **Change factory-default router credentials.** If your router still uses its manufacturer's default login, change it in the router settings. Never publish router credentials.

## Run at startup (optional)

- **Windows:** press `Win+R`, type `shell:startup`, and put a shortcut to `run.bat` there.
- **Linux:** create a systemd service that runs `bash /path/to/wifi-monitor/run.sh --no-browser`.
- **Mac:** add `run.sh` to Login Items, or use a launchd agent.

## Checks

- `python -m unittest discover -s tests -v` runs the 42 tests (the real-browser test is skipped if no browser is found). They use fake routers, so they do not touch your real router.
- `wifi_monitor.log` records problems. Background jobs restart by themselves if they ever crash.
- `http://localhost:8080/api/health` answers `{"ok": true}` while the tool is running.

## Requirements

- Python 3.9 or newer ([download](https://www.python.org/downloads/))
- A computer on the WiFi you want to check (Windows, Mac or Linux)

## Quick start

**Windows:** unzip, then double-click `run.bat`.

**Mac or Linux:**

```bash
cd wifi-monitor
bash run.sh
```

Your browser opens by itself. If not, go to <http://localhost:8080>. Press `Ctrl+C` to stop.

Manual install: `pip install -r requirements.txt` then `python wifi_monitor.py`.

## Open it on your phone

```bash
python wifi_monitor.py --host 0.0.0.0 --password mysecret
```

The window prints the address to open on your phone, for example `http://192.168.1.5:8080`. Use a password so other people on the WiFi cannot open it. On Windows you can pass the same options to `run.bat`.

## Options

| Option | Meaning |
|---|---|
| `--host 0.0.0.0` | Also allow your phone and other devices. Default is this computer only |
| `--port 9000` | Use another port. If 8080 is busy it tries the next ones |
| `--password SECRET` | Ask for a password in the browser |
| `--no-browser` | Do not open the browser automatically |
| `--plan-mbps 100` | Your plan speed. Speed tests then show how much of it you got |
| `--auto-speedtest 6` | Run a speed test every 6 hours (waits while someone is downloading) |
| `--router-user`, `--router-pass`, `--router-url` | Router login, see above |
| `--debug` | Write `router_debug.txt` to help add support for your router |
| `--version` | Show the version |

## Limits

- **Data used** counts this computer. Whole-network numbers come from the router and need UPnP.
- **Usage per device** is not shown yet, because every router brand reports it differently.
- **Router login is tested with fake routers only.** It handles password prompts, plain login forms (including common password scrambling) and the RSA + AES encrypted login that fibre ONTs use. If yours is not supported, use `--debug` and send me the file.
- **The device list** can miss sleeping devices. Phones with a private WiFi address show as "Phone or laptop (private address)". Use **Rename** to name them.
- **WiFi signal** shows on Windows, Mac and Linux with NetworkManager. On a cable connection it shows N/A.
- **Speed test** results change with time of day, signal and what else is using the WiFi. For the best result, test close to the router.

## Troubleshooting

| Problem | Fix |
|---|---|
| `python` is not recognized | Install Python and tick **Add Python to PATH**. On Mac or Linux use `python3` |
| `One package is missing` | Run `pip install -r requirements.txt` |
| Router card says no live stats | Turn on UPnP in the router settings |
| Router login says to install browser mode | Run `pip install playwright`, make sure Edge or Chrome is installed, then press Connect |
| Router login fails | Type the router username and password in the Router login box and press Connect. Make sure the same login works in your browser at the router address. If it still fails, send me the Login report |
| Device shows Unknown | The router and the device share no name. Press **Rename** |
| Speed test says it could not run | Check the internet works. A firewall may block `speed.cloudflare.com` |
| Phone cannot open the page | Start with `--host 0.0.0.0` and allow Python through the firewall on private networks |
| Device list is short | Wait a minute or press **Scan network** again |
| Router ping is empty | Some routers ignore this test. Everything else still works |
| `externally-managed-environment` on Linux | Use `bash run.sh`, which makes its own environment |

## Files

```text
wifi-monitor/
├── wifi_monitor.py    the tool (server and dashboard in one file)
├── requirements.txt   Python packages
├── run.bat            one-click start, Windows
├── run.sh             one-click start, Mac and Linux
├── tests/             automatic tests
├── wifi_data.json     saved history (created on first run, delete to reset)
├── router_login.json  saved router login (created when you press Connect)
├── oui.csv            maker list, downloaded once
├── wifi_monitor.log   problems log
├── README.md          this file
└── LICENSE            MIT license
```

## What changed in 4.7

Everything here is read-only and stays on your own network. The tool never changes anything on your router or on another device.

- **Security card.** A score out of 100 and a plain-words list of what to look at:
  - your **router's hardware address** changing, which is the classic sign of someone intercepting your traffic (checked every 10 seconds, and it becomes an event in your history),
  - the router still using a **factory-default login**, 
  - the router's admin page being **plain HTTP**,
  - **devices that joined and have no name**,
  - any device answering on **Telnet, FTP, SMB or Remote Desktop**.
  It also lists what already looks right, so a clean report is visible too.
- **This computer is talking to.** Which program on this computer is connected to which address right now, with the site name when it has one, refreshed every 5 seconds (`netstat` + `tasklist` on Windows, `ss` on Linux). This is the only device that can be watched this closely; for the others the tool shows time online and, if your router reports it, data used.
- **Check open ports per device.** Open a device and press **Check open ports**: it quietly tries the usual service ports on that device on your own network and lists what answered, so an old camera with Telnet open stands out.
- The security check runs in the background every minute and the connection list every 5 seconds, so the dashboard is already up to date when you open it.

## What changed in 4.6

- **The chart is live now, not a 60-second window.** The tool pushes a reading to the page every second (server-sent events), and the chart scrolls in real time with time marks on the axis. Choose **1m / 5m / 15m** of history with the small buttons. Download and upload at the top update from the same stream, so they are always the current second.
- **Check each person.** Tap any device, in "Who is using it now" or in the table, and a card opens with that device alone: online or last seen, IP, MAC, type, WiFi band, **how long it has been online today**, first seen, and a bar of which hours it was here. When your router reports bytes per device, that shows too; when it does not, the card says so instead of guessing.
- **Security tightened:**
  - Every button press must carry a secret token that only the page served by the tool knows. Another website you have open cannot press Scan, change the router login, or rename a device.
  - The page now runs under a strict Content-Security-Policy with a fresh nonce per load, so a weird device name, SSID or router page cannot smuggle a script into your dashboard. Names are also escaped and control characters stripped.
  - The page cannot be framed by another site (`X-Frame-Options: DENY`, `frame-ancestors 'none'`), sends no referrer, and is never cached.
  - 40 button presses per 10 seconds, then it asks you to wait. Router credentials are sent from the computer running the app to your router. If the router uses plain HTTP, that local-network connection is not encrypted; use a trusted network and prefer HTTPS where your router supports it.
  - It still listens on `127.0.0.1` only unless you pass `--host 0.0.0.0`, and it refuses requests whose Host header is not this machine (that blocks DNS-rebinding tricks).

## What changed in 4.5

- **Both WiFi bands.** A new **WiFi bands** card shows your network on **2.4 GHz and 5 GHz** side by side: name on each band, signal, channel, and which one this computer is on. It reads the real channel from Windows (`netsh`), Mac (`airport`) or Linux (`nmcli`), so a 5 GHz channel 44 is never confused with a 2.4 GHz one.
- **Who is using it now.** A new card lists everyone connected at this moment, with their IP, type and band, your own device first. When the router's device table says which band a phone is on, that shows up too, in this card and in the Connected devices table.
- **"Last 60 seconds" is now "Live"**, as asked. Same graph, same 60 seconds of data.
- The WiFi signal card now says which band you are on (`5 GHz ch 44`), not just a channel number.

## What changed in 4.4

- **Fixed: the router page could not be opened** (`The browser could not open the router page`, HTTP 0 on every try). A form that submits itself with `action="javascript:..."` was being posted to a made-up address. It now posts back to the page it came from.
- **Fixed: browser mode gave up too early** (`TimeoutError: Page.goto ... waiting until "load"`). Many ISP routers never finish loading. It now waits for the page itself, not for every last file, and carries on when the login form is already there.
- **New: the encrypted (RSA + AES) router login**, done in plain Python. This is the login that GPON Home Gateways, Huawei ONTs and other fibre routers use. No extra package to install.
- **Better router detection:** a page titled `GPON Home Gateway` now shows as *Huawei GPON Home Gateway* instead of *unknown*.
- **No scrollbars:** the page, the device table and every panel scroll silently, on Windows, Mac, Linux and phones.
- **Better graphs:** the live graph has a steady scale with gridlines, a smoothed line, an area fill and a dashed peak line, so a single spike no longer flattens everything else. The 30-day chart shows an average line and today stands out. Your speed tests get their own small bar chart.
- **Fits small phones:** one column under 400 px wide, and nothing ever scrolls sideways.

## What changed in 4.3

- **Automatic router detection** (brand and model) from the login page, UPnP and the MAC maker, shown in the dashboard and in the login report.
- **Browser mode:** a hidden real browser logs in like you do, so routers with scrambled logins work.
- **Bug fixed:** a device row could be mixed up with menu text above the table, giving names like "Connected Devices". Fixed for every login method.
- The report now also lists the pages checked when the login works but no device list is found.

## What changed in 4.2

- Router login rebuilt: finds the real login page behind redirects, sends the Referer and browser headers routers expect, fetches a fresh token before each try, handles self-signed HTTPS, and checks that it is really logged in by reading the device list.
- It no longer guesses passwords in other formats unless the login page itself uses them.
- A **Login report** you can copy when login fails, with all secrets removed.
- Bug fixed in testing: tokens could have ended up in the report. They are now always removed.

## What changed in 4.1

**New**
- Outage log with the likely cause, a 30-day usage chart, new device events and browser alerts, device search.
- Plan comparison and scheduled speed tests: `--plan-mbps` and `--auto-speedtest`.
- Starting the tool twice just opens the one that is already running, instead of running two copies that overwrite each other's history.

**Safer**
- Router credentials are entered on the computer running the tool and sent to the router for authentication. When the router uses plain HTTP, those credentials are not encrypted in transit on the local network.
- Stopping the tool in any normal way now saves your history.
- Devices not seen for 3 months are forgotten, so the history file stays small.
- A sleeping laptop is no longer counted as an internet outage.
- Background jobs that end on purpose are no longer restarted.

**Notes**
- Browser notifications work on the computer that runs the tool. A phone opening the page over WiFi cannot show them, because browsers only allow this on secure pages.
- Outages are measured from this computer. If the computer is off, nothing is recorded.

## What changed in 4.0

**New**
- Logs in to the router page automatically and reads device names from it.
- Device model, maker and type for each device, and your own computer is named too.
- Warns if the router still uses the default password.
- Production hardening: crash-proof background jobs, a log file, request time limits, slower password guessing, health check, tests and `--version`.

**Bugs fixed**
- Names from the router could be overwritten by "Unknown" on the next scan. Fixed.
- Your own computer and the router showed as "Unknown". Fixed.

## What changed in 3.0

**New**
- Router detection and whole-network speed and usage over UPnP, for any brand.
- Plain-words connection check, router ping, WiFi channel and link speed.
- Built-in speed test with no extra install. `speedtest-cli` is now only an optional backup.
- Options for host, port, password and browser. Phone address is printed for you.

**Bugs fixed**
- Network was assumed to be `x.x.x.1-254`, so scans failed on other network sizes. It now reads the real range.
- A computer with no internet scanned the wrong network (`127.0.0.x`). Fixed.
- Usage counted every adapter, so VPNs and virtual adapters were counted twice, and adapters named "Local Area Connection" were skipped. It now counts only the adapter connected to your router.
- Switching networks left old devices in the list and falsely marked everyone New. Devices are now kept per network.
- Device scan started 254 `ping` processes and stopped working if `ping` was missing. It is now faster and needs no `ping`.
- Mac MAC addresses with single digits were not matched. Fixed.
- Slow name lookups could freeze a scan. They now stop after 6 seconds.
- Any website open in your browser could press the buttons through localhost. Requests from other sites are now blocked.
- History file could be damaged if the tool was closed while saving. It is now saved safely, and old history is trimmed after 13 months.
- Speed test server names could inject text into the page. They are now escaped.
- The page kept refreshing in a hidden tab and gave no warning if the tool stopped. It now pauses and shows a message.
- Browser disconnects no longer print errors.

## License

MIT. See `LICENSE`.
