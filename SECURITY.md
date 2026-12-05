# Security notes

- Router credentials are not hard-coded. Enter them locally in the dashboard or through command-line options.
- `router_login.json` contains locally saved router credentials. It is excluded by `.gitignore`; never commit it.
- `wifi_data.json` can contain network details, device names, MAC addresses and usage history. It is excluded by `.gitignore`; never commit it.
- Diagnostic logs may contain network or device metadata. Review them before sharing.
- Keep the dashboard bound to `127.0.0.1` unless remote access is required. If using `--host 0.0.0.0`, set `--password`.
- Change factory-default credentials on your router.
