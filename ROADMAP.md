# CyberShield Roadmap

## Version 1.4.1: 18 December 2026

A fix-and-polish release: virus-definition updates fixed on Debian 13 and Cyberdeck OS 2.0 (AppArmor), truthful fail2ban status when it fails to start, Light/Dark theme support that follows the system, and About/Donate only on the first run.

## Version 1.4: CyberShield Shared Threat Memory

CyberShield 1.4 replaces the third-party memory service with CyberShield's own free, public, signed community threat feed.

- **No account, no API key, no third party.** Off by default; off means no network calls.
- **Multi-source verified:** 3 independent machines on 2+ networks and 2+ providers (or 2 plus a public threat feed), a protected list nobody can poison, and an AI review that can hold anything suspicious.
- **Ed25519-signed** feed and lookups, checked inside the app; unsigned, changed, expired or replayed answers are thrown away.
- **Optional anonymized contributions,** a manual Lookup box, and verified community threats in the Threat Memory tab on GNU/Linux and Windows.

## Version 1.2: 16 December 2026

CyberShield 1.2 is a security release: a full audit of the Linux and Windows versions, with every issue fixed, and optional Shared Threat Memory now on Windows too. [Download it here](https://github.com/venuspcs/cybershield/releases/tag/v1.2.0).

- **Windows installs into Program Files.** The installer asks for admin rights once and puts CyberShield in `C:\Program Files\CyberShield`, where only administrators can change its files. Older per-user installs are removed automatically. A copy run from a user-writable folder such as Downloads keeps admin features off.
- **Linux admin helper is a fixed, root-owned file.** It lives at `/usr/libexec/cybershield-root-helper`, and CyberShield checks its owner, permissions and checksum every time it starts.
- **Safer quarantine on Linux.** Files that need root go into a root-only quarantine, and restore and delete work by ID only.
- **Hardening everywhere.** Python loads code only from the install folder, Windows tools run only from System32, Meko connections are HTTPS only and never follow redirects, and the Meko API key stays in a file only you can read.
- **Shared Threat Memory on Windows.** The optional Meko Shared Threat Memory, still off by default, now works on Windows too, with its own Threat Memory tab and Decision Traces.

## Version 1.1: 16 December 2026

CyberShield 1.1 adds optional **Shared Threat Memory**. It arrived on GNU/Linux in 1.1.0 and on Windows in 1.2.0.

- **Remember the attacker:** four detector agents (firewall, intrusion detection, malware and Link Guard) save the risk signals they see, and confirmed attackers become patterns.
- **Cross-machine defense:** with the optional Meko Shared Threat Memory turned on, all your CyberShield computers share one memory, so an attacker who probes one machine is caught early on the next.
- **Plain-English Decision Traces** for every alert and block, and an offline outbox that sends waiting signals once a disconnected computer reconnects.

## Version 1.0: released 15 December 2026

CyberShield 1.0 is out for GNU/Linux and Windows, on both x86-64 and ARM64. Windows and ARM64 were planned for later, but they shipped with 1.0. [Download it here](https://github.com/venuspcs/cybershield/releases/tag/v1.0.0).

- **About page first,** with the Donate section and a Donate button that is always in the bottom right corner.
- **Malware Detection** with ClamAV on GNU/Linux and Microsoft Defender on Windows. Includes quarantine and restore, scan reports and scheduled scans.
- **Firewall manager** in plain language: ufw or firewalld on GNU/Linux, Windows Firewall on Windows.
- **Intrusion detection and automatic blocking:** fail2ban on GNU/Linux, the Security event log and Windows Firewall on Windows.
- **Rootkit detection** with risk levels: rkhunter or chkrootkit on GNU/Linux, a startup and signature check plus Defender Offline scan on Windows.
- **Proton VPN free,** with a country picker, split tunneling and IPv4, IPv6 and DNS leak checks.
- **Real-time protection** for Downloads, USB drives and the links you open.

## Next

| When | What |
|---|---|
| With Cyberdeck OS 2.0 | CyberShield 1.0 or higher is built into the Cyberdeck OS 2.0 Live images. It comes pre-installed on Full and is offered in Install Extras on Lite. |
| After 1.0 | Every release goes out for GNU/Linux and Windows together, on both x86-64 and ARM64. |

- A code-signed Windows installer, so SmartScreen stops warning.
- More ways to see what your network is doing.
- A Flathub listing, for one-click installs from software centers.

## How you can help

Open an issue to tell us what works, what breaks and which protections matter most to you. Pull requests are welcome. CyberShield is free and stays free. If you want to support it, visit [github.com/sponsors/venuspcs](https://github.com/sponsors/venuspcs).
