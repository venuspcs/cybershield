"""Friendly names for network ports."""
NAMES = {'20': 'file transfer (FTP data)', '21': 'file transfer (FTP)', '22': 'remote login (SSH)', '23': 'old unencrypted remote login (Telnet)',
         '25': 'email sending (SMTP)', '53': 'name lookups (DNS)', '67': 'network addresses (DHCP server)', '68': 'network addresses (DHCP)',
         '80': 'websites (HTTP)', '110': 'email (POP3)', '111': 'network file sharing helper (rpcbind)', '123': 'clock sync (NTP)',
         '137': 'Windows file sharing names', '138': 'Windows file sharing', '139': 'Windows file sharing', '143': 'email (IMAP)', '161': 'device monitoring (SNMP)',
         '443': 'secure websites (HTTPS)', '445': 'Windows/Samba file sharing', '465': 'secure email sending', '546': 'IPv6 network addresses (DHCPv6 client)',
         '547': 'IPv6 network addresses (DHCPv6 server)', '587': 'email sending', '631': 'printing (CUPS)', '853': 'private name lookups (DNS over TLS)',
         '993': 'secure email (IMAPS)', '995': 'secure email (POP3S)', '1194': 'OpenVPN', '1900': 'device discovery (UPnP/SSDP)', '2049': 'network file sharing (NFS)',
         '3000': 'web app (often Open WebUI or Grafana)', '3306': 'MySQL database', '3389': 'remote desktop (RDP)', '3443': 'secure web app (alternate HTTPS)',
         '4713': 'network sound (PulseAudio)', '5000': 'web app / UPnP', '5353': 'local device discovery (mDNS/Avahi)', '5355': 'local name lookups (LLMNR)',
         '5432': 'PostgreSQL database', '5900': 'remote desktop (VNC)', '6379': 'Redis database', '6881': 'BitTorrent', '7860': 'AI web app (Gradio)',
         '8000': 'web app', '8080': 'web app (alternate HTTP)', '8096': 'Jellyfin media server', '8384': 'Syncthing web page', '8443': 'secure web app (alternate HTTPS)',
         '8920': 'Jellyfin (secure)', '9090': 'Cockpit web admin', '11434': 'Ollama local AI', '21027': 'Syncthing discovery', '22000': 'Syncthing',
         '25565': 'Minecraft server', '27017': 'MongoDB database', '32400': 'Plex media server', '51413': 'Transmission BitTorrent', '51820': 'WireGuard VPN'}


def name(port):
    p = str(port).split('/')[0]
    if p in NAMES:
        return NAMES[p]
    if p.isdigit():
        n = int(p)
        if 1714 <= n <= 1764:
            return 'KDE Connect (phone link)'
        if 6881 <= n <= 6889:
            return 'BitTorrent'
        if 32768 <= n <= 60999:
            return 'temporary port used by a program'
    return ''
