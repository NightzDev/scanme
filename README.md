<img src="./assets/header.svg" width="100%" alt="scanme: recon for authorized security testing"/>

[![Tests](https://github.com/NightzDev/scanme/actions/workflows/tests.yml/badge.svg)](https://github.com/NightzDev/scanme/actions/workflows/tests.yml)

An async reconnaissance toolkit for the terminal. No API keys or accounts needed.

**Only scan systems you own or have written permission to test.** Unauthorized scanning may be illegal. See [SECURITY.md](SECURITY.md).

## Install

Requires Python 3.10 or newer.

```bash
git clone https://github.com/NightzDev/scanme.git
cd scanme
pip install .
```

## Use

```bash
scanme netscan example.com -p 80,443
scanme webscan example.com --subdomains
scanme                                    # interactive menu
```

| Command | What it does |
| :--- | :--- |
| `netscan` | Scans ports, grabs banners and identifies services. Ports 1-1024 by default, `--quick` for 1-100, `--full` for all. |
| `webscan` | Checks security headers, TLS, WAF and technologies. `--subdomains` also lists subdomains and checks for takeover. |
| `dnsscan` | Reads DNS records, tests zone transfer and tries common subdomains. |
| `recon` | Looks up WHOIS, reverse DNS and IP addresses. |
| `wpscan` | Finds the WordPress version, plugins, users and themes. |
| `dirbust` | Looks for common directories and files. Accepts `-w wordlist.txt` and `-x php,html`. |
| `cmsdetect` | Identifies 34 platforms, from WordPress and Shopify to Next.js and Django. |
| `fullscan` | Runs `cmsdetect`, `netscan`, `webscan`, `dnsscan` and `recon`. |

### Options

These go **before** the command:

```bash
scanme --output json netscan example.com                     # JSON in the terminal
scanme --output report webscan example.com                   # saves a JSON file
scanme --proxy http://127.0.0.1:8080 cmsdetect example.com   # HTTP proxy
scanme --timeout 5 --concurrency 500 netscan example.com
```

`--proxy` covers web requests only. Port scans, DNS, WHOIS and TLS checks still connect directly, so do not rely on it to hide your address. SOCKS and Tor are not supported.

Run `scanme --help` or `scanme <command> --help` for the rest.

## Add a scanner

Each scanner extends `AsyncScanEngine` and implements `run`:

```python
from scanme.core.engine import AsyncScanEngine
from scanme.core.models import ScanResult, ScanTarget

class MyScanner(AsyncScanEngine):
    name = "myscanner"

    async def run(self, target: ScanTarget, ui=None) -> ScanResult:
        result = ScanResult(module=self.name, target=target.host)
        session = await self.get_session()
        # your scan here
        return result
```

[CONTRIBUTING.md](CONTRIBUTING.md) covers setup, tests and how to register it. Released under the [MIT license](LICENSE).
