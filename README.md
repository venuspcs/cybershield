# CyberShield

> **[💖 Help me keep this free - Sponsor Now →](https://github.com/sponsors/venuspcs)**

**One free app that keeps your computer safe, in plain language. For GNU/Linux and Windows, on Intel/AMD (x86-64) and ARM64.**

CyberShield puts antivirus scanning, a firewall you can actually read, break-in alerts with automatic blocking, rootkit checks and a free VPN in one simple window. No account, no subscription, no tracking, no ads. It is free and open source, built by a disabled Navy veteran with no company behind it.

![CyberShield on Windows: Status](docs/screenshots/windows-status.png)

**CyberShield 1.4.1** is a fix-and-polish release. Virus-definition updates now work on Debian 13 and Cyberdeck OS 2.0, where AppArmor blocked CyberShield's own freshclam settings. Automatic blocking now reports fail2ban truthfully: if fail2ban fails to start, CyberShield says so and shows why, instead of saying it is on. CyberShield follows your system's Light or Dark theme (or you can pick Light, Dark or high contrast in Settings), and the About/Donate page opens only the first time you start it; after that it opens straight to Status. The Donate button stays in the bottom right.

**New in CyberShield 1.4.0: Verified Shared Threat Memory.** CyberShield now has its own free, public community threat feed, built on our own Cloudflare infrastructure. Every feed and lookup answer is **digitally signed (Ed25519)**. A threat is shared only after several independent CyberShield machines on different networks and providers reported it (a multi-network quorum), it passed the protected allowlist, and an AI review found no sign of a false positive or a poisoning attempt. No account, no API key, no third party, and it is off by default.

**Watch the walkthrough:** [Cyberdeck OS 2: Your Private Digital Fortress on YouTube](https://youtu.be/j5BixHKhTME) (CyberShield 1.4.1 starts at [04:21](https://youtu.be/j5BixHKhTME?t=261))

[![Watch Cyberdeck OS 2: Your Private Digital Fortress on YouTube](https://img.youtube.com/vi/j5BixHKhTME/hqdefault.jpg)](https://youtu.be/j5BixHKhTME)

**Watch the demo:** [CyberShield 1.4.0 Shared Threat Memory on YouTube](https://youtu.be/iWJcDY4XgBk)

## Download

CyberShield **1.5.0** is the current version. It has the x86-64 Flatpak and the Windows x64 and ARM64 portable zips. The 1.5.0 Windows setup.exe installers and the ARM64 Flatpak are not built yet, so for those, the newest files are on the [CyberShield 1.4.1 release](https://github.com/venuspcs/cybershield/releases/tag/v1.4.1).

| Your computer | Download |
|---|---|
| **Windows**, Intel or AMD (most PCs and laptops) | [CyberShield-1.5.0-windows-x64.zip](https://github.com/venuspcs/cybershield/releases/download/v1.5.0/CyberShield-1.5.0-windows-x64.zip) (portable zip), or the [CyberShield 1.4.1 setup.exe installer](https://github.com/venuspcs/cybershield/releases/download/v1.4.1/CyberShield-1.4.1-windows-x64-setup.exe) |
| **Windows on ARM** (Snapdragon laptops, Raspberry Pi 5) | [CyberShield-1.5.0-windows-arm64.zip](https://github.com/venuspcs/cybershield/releases/download/v1.5.0/CyberShield-1.5.0-windows-arm64.zip) (portable zip), or the [CyberShield 1.4.1 setup.exe installer](https://github.com/venuspcs/cybershield/releases/download/v1.4.1/CyberShield-1.4.1-windows-arm64-setup.exe) |
| **GNU/Linux**, Intel or AMD | [CyberShield-1.5.0-x86_64.flatpak](https://github.com/venuspcs/cybershield/releases/download/v1.5.0/CyberShield-1.5.0-x86_64.flatpak) |
| **GNU/Linux on ARM64** (Raspberry Pi 5 and other ARM64 boards) | [CyberShield-1.4.1-aarch64.flatpak](https://github.com/venuspcs/cybershield/releases/download/v1.4.1/CyberShield-1.4.1-aarch64.flatpak) (newest ARM64 Flatpak; 1.5.0 is not built for ARM64 yet) |

Checksums: [SHA256SUMS.txt for 1.5.0](https://github.com/venuspcs/cybershield/releases/download/v1.5.0/SHA256SUMS.txt) and [SHA256SUMS.txt for 1.4.1](https://github.com/venuspcs/cybershield/releases/download/v1.4.1/SHA256SUMS.txt). The 1.5.0 files are on the [1.5.0 release page](https://github.com/venuspcs/cybershield/releases/tag/v1.5.0). Website: [venuspcs.github.io/cybershield](https://venuspcs.github.io/cybershield/).

## What it does

- **Malware Detection.** Quick, full, folder and file scans with ClamAV on GNU/Linux and Microsoft Defender on Windows. Threats are quarantined, and you can restore or delete them.
- **Real-time protection.** Your Downloads folder and USB drives are checked as files arrive. Link Guard checks links before they open in your browser (GNU/Linux).
- **Firewall in plain words.** Every rule is explained in everyday language. Open or block a port, block an address, or turn the firewall on with one click (ufw or firewalld on GNU/Linux, Windows Firewall on Windows).
- **Intrusion alerts and automatic blocking.** CyberShield spots someone guessing passwords and blocks them (fail2ban on GNU/Linux, the Security event log and Windows Firewall on Windows). It also lists every open port and what is listening on it.
- **Rootkit and startup check.** Every finding gets a risk level, from Safe to High, with what it means and what to do (rkhunter or chkrootkit on GNU/Linux, a startup and signature check plus Defender Offline scan on Windows).
- **Proton VPN free, built in.** Choose a country, connect and disconnect, use split tunneling, and run an IPv4, IPv6 and DNS leak check (NetworkManager on GNU/Linux, WireGuard for Windows).
- **Status at a glance.** One score shows which protections are on, plus scan reports and scheduled scans.
- **One-click setup.** CyberShield finds missing tools and installs them for you. It never removes other software to do it.

## Threat Memory and CyberShield Shared Threat Memory (new in 1.4.0, optional)

CyberShield remembers the attacker. Its detectors work as separate agents: **firewall_agent** (port scans), **ids_agent** (SSH and sign-in attempts), **malware_agent** (downloads and malware hits) and **web_guard_agent** (Link Guard). Each one saves the **risk signals** it sees. Ordinary traffic is never saved. Before CyberShield allows something, asks for a step-up confirmation, or blocks it, it looks back for earlier signals and **confirmed attacker patterns** about the same address, domain, hash or account, and every decision gets a plain-English **Decision Trace** in the **Threat Memory** tab.

New in 1.4.0, **CyberShield Shared Threat Memory** is CyberShield's own free, public community threat feed. No account, no API key, no third party.

- **Off by default.** With it off, CyberShield makes no network calls at all. Turn it on in **Settings > CyberShield Shared Threat Memory**.
- **Verified before it is shared.** One computer's report is never published. A threat is listed only after at least 3 independent CyberShield machines on 2 or more separate networks and 2 or more providers reported it (or 2 plus a public threat feed such as abuse.ch), it passed a protected list (home networks, DNS resolvers like 1.1.1.1 and 8.8.8.8, CDNs, update servers, big sites), and an AI review found no sign of a false positive or a poisoning attempt.
- **Signed.** Every feed and lookup answer is signed (Ed25519). CyberShield checks the signature with the key built into the app and throws away anything unsigned, changed, expired or replayed, even the copy saved on disk.
- **Contributing is a second opt-in.** "Contribute anonymized threat signals" sends only an attacker's internet address, a malware file's SHA-256 or a look-alike phishing domain, with the kind of attack and a count, when your computer blocked it on its own. Never file names, user names, computer names or your own addresses.
- **Cross-machine blocking on Windows** happens only for a signed, verified threat that also tried at least 3 times on your PC, with automatic blocking on and admin rights, and never for home-network or protected addresses.
- **Lookup box.** Check any address, domain or SHA-256 hash against your computer's memory and the signed community feed.

**ContextCon Challenge 3 benchmark.** bench/challenge3.py builds a 1,684-event, 48-hour stream across four machines with 17 planted multi-step attacks mixed into everyday traffic, then runs the detectors with no shared memory and with shared memory:

    python3 bench/challenge3.py                 # offline: no shared memory vs shared memory

![CyberShield Threat Memory tab with verified community threats and a plain-English Decision Trace](docs/screenshots/threat-memory.png)

## Install

### Windows
1. For CyberShield 1.5.0, download the **portable zip** for your computer: **x64** for Intel or AMD, **ARM64** for Snapdragon or Raspberry Pi 5. If you prefer a setup.exe installer, the newest one is on the [CyberShield 1.4.1 release](https://github.com/venuspcs/cybershield/releases/tag/v1.4.1).
2. Unzip the portable zip and run **Install CyberShield.cmd** inside it, or run the 1.4.1 setup.exe. If SmartScreen says "Windows protected your PC", click **More info**, then **Run anyway**. CyberShield is not code-signed yet.
3. Follow the installer. Windows asks for admin rights: CyberShield installs into **C:\Program Files\CyberShield** for everyone on the computer, where only administrators can change its files (since 1.2.0). It adds Start menu and desktop icons.
4. When CyberShield opens, Windows asks once for admin rights. Answer **Yes** so CyberShield can manage the firewall, read the Security log, handle quarantine and run the VPN.

*Portable instead:* unzip the zip file and run **Install CyberShield.cmd** inside it (it also installs into Program Files). Double-clicking **CyberShield.exe** straight from Downloads or the Desktop works for a look around, but admin features stay off there, because any program could change files in those folders.
*Uninstall:* Settings > Apps > CyberShield, or the **Uninstall CyberShield** program in the install folder.

### GNU/Linux (Flatpak)
1. Install Flatpak and Flathub if you don't already have them: see [flathub.org/setup](https://flathub.org/setup). On Debian, Ubuntu and Raspberry Pi OS run `sudo apt install flatpak`, then `sudo flatpak remote-add --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo`.
2. Install the bundle for your computer **system-wide** (recommended):
   ```
   sudo flatpak install ./CyberShield-1.5.0-x86_64.flatpak     # Intel or AMD
   sudo flatpak install ./CyberShield-1.4.1-aarch64.flatpak    # ARM64 / Raspberry Pi 5 (newest ARM64 Flatpak)
   ```
   Flatpak downloads the free runtime it needs from Flathub. A system-wide install lives in a root-owned folder, so nothing running as you (including malware) can change CyberShield's files. A `--user` install still works, but CyberShield will warn you about it.
   On first start, CyberShield asks to install its small admin helper as a root-owned file at `/usr/libexec/cybershield-root-helper` and checks its fingerprint every time it starts (since 1.2.0).
3. Open **CyberShield** from your app menu, or run `flatpak run io.github.venuspcs.CyberShield`.
4. On the **Status** tab, press **Install everything missing** to install ClamAV, ufw, fail2ban, rkhunter and WireGuard tools. Your computer asks for your password once.

### Check your download
```
sha256sum -c SHA256SUMS.txt --ignore-missing                      # GNU/Linux
Get-FileHash .\CyberShield-1.5.0-windows-x64.zip              # Windows PowerShell; compare with SHA256SUMS.txt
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

## Screenshots (Design Playbook v1.5.0)

| Light Mode | Dark Mode |
| --- | --- |
| ![CyberShield Light Mode](docs/screenshots/design-playbook-gate/status-light-1280.png) | ![CyberShield Dark Mode](docs/screenshots/design-playbook-gate/status-dark-1280.png) |
