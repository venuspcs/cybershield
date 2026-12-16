# CyberShield Roadmap

## Version 1.1: 16 December 2026

CyberShield 1.1 adds optional **Shared Threat Memory**. The source is on `main`; installers and Flatpaks for 1.1.0 will be posted on the [releases page](https://github.com/venuspcs/cybershield/releases).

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
