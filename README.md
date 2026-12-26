# TryHackMe Writeups

Writeups of blue team challenges I've solved on [TryHackMe](https://tryhackme.com), written as investigations: what I looked at, why, and what it told me.

Answers are redacted. Flags, passwords and other values that would solve a challenge directly are replaced with `[REDACTED]` in the text and covered on screenshots, so the writeups show the methodology, not the solutions.

## Writeups

If you only have time for one, start with [Tempest](tempest/): a full investigation of an attack, from initial access to the attacker's actions on the host.

| Writeup | Difficulty | Category | Tools |
|---|---|---|---|
| [Benign](benign/) | Medium | Log Analysis | Splunk |
| [Boogeyman 1](boogeyman-1/) | Medium | Incident Response | jq, Wireshark, tshark, lnkparse |
| [Boogeyman 2](boogeyman-2/) | Medium | Phishing Analysis, Endpoint Forensics | Volatility 3, olevba, strings |
| [Boogeyman 3](boogeyman-3/) | Medium | Log Analysis | Kibana, Sysmon |
| [Carnage](carnage/) | Medium | Network Forensics | Wireshark |
| [Investigating with Splunk](investigating-with-splunk/) | Medium | Log Analysis | Splunk, CyberChef |
| [ItsyBitsy](itsybitsy/) | Medium | Log Analysis | Kibana |
| [Tempest](tempest/) | Medium | Incident Response | Timeline Explorer, Wireshark, Brim, EvtxECmd |
| [Warzone 1](warzone-1/) | Medium | Network Forensics, Threat Intelligence | Wireshark, Brim, VirusTotal |
| [Warzone 2](warzone-2/) | Medium | Network Forensics, Threat Intelligence | Brim, Wireshark, VirusTotal |
| [Infinity Shell](infinity-shell/) | Easy | Endpoint Forensics, Log Analysis | grep, CyberChef |
| [Investigating Windows](investigating-windows/) | Easy | Endpoint Forensics, Log Analysis | PowerShell, Event Viewer, Task Scheduler |
| [Mr. Phisher](mr-phisher/) | Easy | Phishing Analysis | LibreOffice Writer, Python |
| [Phishing Books](phishing-books/) | Easy | Phishing Analysis, Threat Intelligence | CyberChef, Firefox DevTools, MITRE ATT&CK |
| [Shadow Trace](shadow-trace/) | Easy | Endpoint Forensics | PEStudio, CyberChef |
| [Snapped Phish-ing Line](snapped-phishing-line/) | Easy | Phishing Analysis | VirusTotal, CyberChef |
| [Stolen Mount](stolen-mount/) | Easy | Network Forensics | Wireshark, CrackStation |
| [Summit](summit/) | Easy | Detection Engineering | Malware Sandbox, Sigma |
| [The Greenholt Phish](the-greenholt-phish/) | Easy | Phishing Analysis | Thunderbird, VirusTotal, who.is, dmarcian |

<details>
<summary>Categories</summary>

- **Incident Response**: a full investigation of an attack, covering three or more of the areas below
- **Endpoint Forensics**: host artifacts such as event logs, Sysmon, the registry and the file system
- **Network Forensics**: packet captures and network traffic
- **Log Analysis**: searching and correlating logs, in a SIEM or in raw log files
- **Phishing Analysis**: emails, headers, attachments and links
- **Threat Intelligence**: IOCs, threat intel platforms, attribution
- **Detection Engineering**: writing and tuning detection rules
- **OSINT**: open-source research

</details>

---

By Przemyslaw Babij ([@n1cebot](https://github.com/n1cebot))
