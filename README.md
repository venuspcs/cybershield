# CyberShield

**One free app that keeps your computer safe, in plain language. For GNU/Linux and Windows, on Intel/AMD (x86-64) and ARM64.**

CyberShield puts antivirus scanning, a firewall you can actually read, break-in alerts with automatic blocking, rootkit checks and a free VPN in one simple window. No account, no subscription, no tracking, no ads. It is free and open source, built by a disabled Navy veteran with no company behind it.

![CyberShield on Windows: Status](docs/screenshots/windows-status.png)

**New in CyberShield 1.2.0: security hardening for Linux and Windows, and Shared Threat Memory now on Windows too.** A full security audit tightened how CyberShield runs with admin rights. On Windows it now installs into `C:\Program Files\CyberShield`, where only administrators can change its files. On GNU/Linux the admin helper is a fixed, root-owned file that is checksum-verified every time it starts.

**New in 1.1.0: Shared Threat Memory.** CyberShield now remembers the attacker. When one of your computers spots suspicious activity, your other CyberShield computers can remember it too, so repeat attackers get stopped before they finish a multi-step attack, and every alert and block comes with a plain-English explanation of why.

## Download

CyberShield **1.2.0** is the current version, with ready-to-install files for all four platforms on the [releases page](https://github.com/venuspcs/cybershield/releases).

| Your computer | Download |
|---|---|
| **Windows**, Intel or AMD (most PCs and laptops) | [CyberShield-1.2.0-windows-x64-setup.exe](https://github.com/venuspcs/cybershield/releases/download/v1.2.0/CyberShield-1.2.0-windows-x64-setup.exe) (installer) or [portable zip](https://github.com/venuspcs/cybershield/releases/download/v1.2.0/CyberShield-1.2.0-windows-x64.zip) |
| **Windows on ARM** (Snapdragon laptops, Raspberry Pi 5) | [CyberShield-1.2.0-windows-arm64-setup.exe](https://github.com/venuspcs/cybershield/releases/download/v1.2.0/CyberShield-1.2.0-windows-arm64-setup.exe) (installer) or [portable zip](https://github.com/venuspcs/cybershield/releases/download/v1.2.0/CyberShield-1.2.0-windows-arm64.zip) |
| **GNU/Linux**, Intel or AMD | [CyberShield-1.2.0-x86_64.flatpak](https://github.com/venuspcs/cybershield/releases/download/v1.2.0/CyberShield-1.2.0-x86_64.flatpak) |
| **GNU/Linux on ARM64** (Raspberry Pi 5 and other ARM64 boards) | [CyberShield-1.2.0-aarch64.flatpak](https://github.com/venuspcs/cybershield/releases/download/v1.2.0/CyberShield-1.2.0-aarch64.flatpak) |

Checksums: [SHA256SUMS.txt](https://github.com/venuspcs/cybershield/releases/download/v1.2.0/SHA256SUMS.txt). All files are on the [1.2.0 release page](https://github.com/venuspcs/cybershield/releases/tag/v1.2.0). Website: [venuspcs.github.io/cybershield](https://venuspcs.github.io/cybershield/).

## What it does

- **Malware Detection.** Quick, full, folder and file scans with ClamAV on GNU/Linux and Microsoft Defender on Windows. Threats are quarantined, and you can restore or delete them.
- **Real-time protection.** Your Downloads folder and USB drives are checked as files arrive. Link Guard checks links before they open in your browser (GNU/Linux).
- **Firewall in plain words.** Every rule is explained in everyday language. Open or block a port, block an address, or turn the firewall on with one click (ufw or firewalld on GNU/Linux, Windows Firewall on Windows).
- **Intrusion alerts and automatic blocking.** CyberShield spots someone guessing passwords and blocks them (fail2ban on GNU/Linux, the Security event log and Windows Firewall on Windows). It also lists every open port and what is listening on it.
- **Rootkit and startup check.** Every finding gets a risk level, from Safe to High, with what it means and what to do (rkhunter or chkrootkit on GNU/Linux, a startup and signature check plus Defender Offline scan on Windows).
- **Proton VPN free, built in.** Choose a country, connect and disconnect, use split tunneling, and run an IPv4, IPv6 and DNS leak check (NetworkManager on GNU/Linux, WireGuard for Windows).
- **Status at a glance.** One score shows which protections are on, plus scan reports and scheduled scans.
- **One-click setup.** CyberShield finds missing tools and installs them for you. It never removes other software to do it.

## Shared Threat Memory (new in 1.1.0, optional)

CyberShield remembers the attacker. Its detectors work as separate agents: **firewall_agent** (port scans), **ids_agent** (SSH and sign-in attempts), **malware_agent** (downloads and ClamAV hits) and **web_guard_agent** (Link Guard). Each one saves the **risk signals** it sees, tagged with the machine, the detector, the address, domain, file hash or account, the kind of signal, how serious it is and when it happened. Ordinary traffic is never saved.

Before CyberShield allows something, asks for a step-up confirmation, or blocks it, it looks back for earlier signals and **confirmed attacker patterns** about the same address, domain, hash or account. That connects the dots: someone who scans your Rig and then guesses passwords on your Cyberdeck gets caught on the second machine, steps before they get in. When a multi-step attack or a repeat attacker is confirmed, it is promoted to a pattern, so the next time that attacker shows up anywhere it is stopped at the first step.

Every decision gets a plain-English **Decision Trace**: which detector fired, which earlier signals and patterns were found (with their scores and where they came from), how the risk added up past the line, and why CyberShield acted. Read them in the **Threat Memory** tab.

- **Off by default.** With Meko off, this memory stays on your computer and CyberShield makes no network calls at all.
- **Meko mode.** Turn it on in **Settings > Meko Shared Threat Memory** with your own [Meko](https://mekodata.ai) API key, and all your computers share one memory. Signals go to one datapack (default **CyberShield**) and confirmed patterns to a second one (default **CyberShield-Patterns**; if that one can't be made, patterns stay in the first). Decision traces are saved to Meko too.
- **Your key stays private.** It is masked on screen, kept in its own file that only you can read (mode 600), never written to logs or settings, and never shared.
- **Offline-safe.** If Meko can't be reached, signals wait in a private outbox and are sent later.

**ContextCon Challenge 3 benchmark.** bench/challenge3.py builds a 1,684-event, 48-hour stream across four machines with 17 planted multi-step attacks mixed into everyday traffic, then runs the detectors with no shared memory and with shared memory:

    python3 bench/challenge3.py                 # offline: no shared memory vs shared memory (in-process stand-in for Meko)
    python3 bench/challenge3.py --live-meko     # adds a run against the real Meko datapacks

**Live Meko results** (1,684 events over 48 simulated hours, 4 machines, 17 planted attack campaigns):

| | No shared memory | Shared Threat Memory (live Meko) |
|---|---|---|
| Attacks stopped | 2 of 17 | **17 of 17** |
| Attacks that completed | 15 | **0** |
| Caught at least 1 step early | 2 | **13** (2.06 steps early on average) |
| False-positive blocks | 0 | **0** |
| Decisions that used another machine's signals | 0 | **93** |
| Attacker patterns promoted | 2 | **17** |
| Decision Traces saved | 0 | **73** |

![CyberShield Threat Memory tab with shared signals and a plain-English Decision Trace](docs/screenshots/threat-memory.png)

## Install

### Windows
1. Download the **setup.exe** for your computer: **x64** for Intel or AMD, **ARM64** for Snapdragon or Raspberry Pi 5.
2. Run it. If SmartScreen says "Windows protected your PC", click **More info**, then **Run anyway**. CyberShield is not code-signed yet.
3. Follow the installer. Windows asks for admin rights: CyberShield installs into **C:\Program Files\CyberShield** for everyone on the computer, where only administrators can change its files (since 1.2.0). It adds Start menu and desktop icons.
4. When CyberShield opens, Windows asks once for admin rights. Answer **Yes** so CyberShield can manage the firewall, read the Security log, handle quarantine and run the VPN.

*Portable instead:* unzip the zip file and run **Install CyberShield.cmd** inside it (it also installs into Program Files). Double-clicking **CyberShield.exe** straight from Downloads or the Desktop works for a look around, but admin features stay off there, because any program could change files in those folders.
*Uninstall:* Settings > Apps > CyberShield, or the **Uninstall CyberShield** program in the install folder.

### GNU/Linux (Flatpak)
1. Install Flatpak and Flathub if you don't already have them: see [flathub.org/setup](https://flathub.org/setup). On Debian, Ubuntu and Raspberry Pi OS run `sudo apt install flatpak`, then `sudo flatpak remote-add --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo`.
2. Install the bundle for your computer **system-wide** (recommended):
   ```
   sudo flatpak install ./CyberShield-1.2.0-x86_64.flatpak     # Intel or AMD
   sudo flatpak install ./CyberShield-1.2.0-aarch64.flatpak    # ARM64 / Raspberry Pi 5
   ```
   Flatpak downloads the free runtime it needs from Flathub. A system-wide install lives in a root-owned folder, so nothing running as you (including malware) can change CyberShield's files. A `--user` install still works, but CyberShield will warn you about it.
   On first start, CyberShield asks to install its small admin helper as a root-owned file at `/usr/libexec/cybershield-root-helper` and checks its fingerprint every time it starts (since 1.2.0).
3. Open **CyberShield** from your app menu, or run `flatpak run io.github.venuspcs.CyberShield`.
4. On the **Status** tab, press **Install everything missing** to install ClamAV, ufw, fail2ban, rkhunter and WireGuard tools. Your computer asks for your password once.

### Check your download
```
sha256sum -c SHA256SUMS.txt --ignore-missing                      # GNU/Linux
Get-FileHash .\CyberShield-1.2.0-windows-x64-setup.exe         # Windows PowerShell; compare with SHA256SUMS.txt
```

## Screenshots

| | |
|---|---|
| ![About](docs/screenshots/windows-about.png) | ![Malware Detection and quarantine](docs/screenshots/windows-quarantine.png) |
| ![Firewall](docs/screenshots/windows-firewall.png) | ![Rootkit and startup check](docs/screenshots/windows-rootkit.png) |
| ![VPN](docs/screenshots/windows-vpn.png) | ![GNU/Linux Status](docs/screenshots/linux-status.png) |

## Support the work

CyberShield is free and stays free. Every security test, bug fix and new feature costs real money in AI tools and test hardware. If it keeps your computer safe, please chip in at **[github.com/sponsors/venuspcs](https://github.com/sponsors/venuspcs)**. Even $3 keeps the next version coming.

By [Richard Colbert](https://x.com/VeteranPrepper), a disabled Navy veteran, at [veteranprepper.org](https://www.veteranprepper.org). See the [roadmap](ROADMAP.md) for what comes next.

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).
