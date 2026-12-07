# Summit | TryHackMe Writeup

- **Author:** [n1cebot](https://github.com/n1cebot)
- **Platform:** TryHackMe
- **Difficulty:** Easy
- **OS:** Windows
- **Room:** [Summit](https://tryhackme.com/room/summit)
- **Category:** Detection Engineering
- **Tools:** Malware Sandbox, Sigma

## Scenario

> After participating in one too many incident response activities, PicoSecure has decided to conduct a threat simulation and detection engineering engagement to bolster its malware detection capabilities. You have been assigned to work with an external penetration tester in an iterative purple-team scenario. The tester will be attempting to execute malware samples on a simulated internal user workstation. At the same time, you will need to configure PicoSecure's security tools to detect and prevent the malware from executing.
>
> Following the Pyramid of Pain's ascending priority of indicators, your objective is to increase the simulated adversaries' cost of operations and chase them away for good. Each level of the pyramid allows you to detect and prevent various indicators of attack.

This room is a purple-team exercise with a pentester called Sphinx. Every time I detected one of his samples, he came back with a new one, so each round pushed me one level higher on the Pyramid of Pain.

## Questions

- **Q1.** What is the first flag you receive after successfully detecting sample1.exe?
- **Q2.** What is the second flag you receive after successfully detecting sample2.exe?
- **Q3.** What is the third flag you receive after successfully detecting sample3.exe?
- **Q4.** What is the fourth flag you receive after successfully detecting sample4.exe?
- **Q5.** What is the fifth flag you receive after successfully detecting sample5.exe?
- **Q6.** What is the final flag you receive from Sphinx?

## Getting Started

I started by reading the first email from Sphinx. He said he'd run malware samples on a simulated user account and upgrade them every time my detections got better. He started with `sample1.exe` and suggested scanning it in the Malware Sandbox to find a unique way to tell this file apart.

![Sphinx's first email with sample1.exe](images/sphinx-email-intro.png)

## Level 1: Hash Values (sample1.exe)

I submitted `sample1.exe` to the Malware Sandbox. The report tagged it as `Trojan.Metasploit.A` and listed its MD5, SHA1 and SHA256 hashes.

![Malware Sandbox report for sample1.exe](images/sandbox-sample1-report.png)

Hashes are the bottom level of the Pyramid of Pain and the easiest way to point at one exact file, so that's where I started. I went to **IOC Management > Manage Hashes** and added the MD5 (`cbda8ae000aa9cbe7c8b982bae006c2a`) to the Hash Blocklist. The page confirmed that `sample1.exe` was blocked.

![MD5 hash added to the Hash Blocklist](images/hash-blocklist-md5-rule.png)

Sphinx replied that my detection stopped his malware, and his email had the first flag, `[REDACTED]` (Q1). He also explained why hashes are weak: he just recompiled the malware, got a new hash and `sample2.exe` ran without any problem.

![Sphinx's reply with sample2.exe](images/sphinx-email-sample2.png)

## Level 2: IP Addresses (sample2.exe)

Next up on the pyramid are IP addresses, so after scanning `sample2.exe` I went straight to the **Network Activity** section.

![Network Activity of sample2.exe](images/sandbox-sample2-network-activity.png)

There were three connections. Two went to `40.97.128.3` and `40.97.128.4` on port 443, both in the Microsoft Corporation ASN. The third one was the odd one out: an HTTP GET to `154.35.10.113` on port `4444`. The sandbox showed 0 threats, but 4444 is Metasploit's default listener port, so this looked like the C2 server to me.

I added a rule in **IOC Management > Firewall Rule Manager** to block outgoing traffic to that IP:

- Type: `Egress`
- Source IP: `Any`
- Destination IP: `154.35.10.113`
- Action: `Deny`

![Egress firewall rule for 154.35.10.113](images/firewall-egress-rule.png)

The rule stopped `sample2.exe` from reaching the C2 server, and Sphinx's next email had the second flag, `[REDACTED]` (Q2). He wasn't too worried, though. He had signed up with a cloud provider, so he had lots of new public IPs, and his server was already running from a new one with more backups ready.

![Sphinx's reply with sample3.exe](images/sphinx-email-sample3.png)

## Level 3: Domain Names (sample3.exe)

Blocking one more IP would just make him switch to a backup, so I moved up to domain names. I scanned `sample3.exe` and checked Network Activity again.

![Network Activity of sample3.exe](images/sandbox-sample3-network-activity.png)

The sample looked up two domains. `services.microsoft.com` resolved to `40.97.128.4` in the Microsoft ASN, so I took it as legit. The other one, `emudyn.bresonicz.info`, resolved to `62.123.140.9`. The sample used it for a request on port 1337 and to download `backdoor.exe`, which then connected back to the same host. That was clearly the one to block.

I blocked it in **IOC Management > DNS Rule Manager** with category `Malware`, domain `emudyn.bresonicz.info` and action `Deny`.

![DNS rule blocking emudyn.bresonicz.info](images/dns-rule-block-domain.png)

That worked and I got the third flag, `[REDACTED]` (Q3). This time Sphinx said that blocking hashes, IPs or domains wouldn't help anymore and that I should look at the artifacts (or changes) `sample4.exe` leaves on the victim's host.

![Sphinx's reply with sample4.exe](images/sphinx-email-sample4.png)

## Level 4: Host Artifacts (sample4.exe)

I was looking for changes on the host, so after scanning `sample4.exe` I opened the **Registry Activity** section. There were three events, but two of them came from `explorer.exe` and `notepad.exe`. Only one came from `sample4.exe` itself.

![Registry Activity of sample4.exe](images/sandbox-sample4-registry-activity.png)

![sample4.exe writing DisableRealtimeMonitoring](images/sandbox-sample4-defender-registry-write.png)

`sample4.exe` wrote `1` to `DisableRealtimeMonitoring` under `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`. That turns off Windows Defender's real-time protection, so the malware can run without being scanned.

Blocking a hash, IP or domain wouldn't help here, so I added a Sigma rule for Sysmon events and picked **Registry Modifications**. I used the same `Real-Time Protection` key from the sandbox report and set the rest of the conditions:

```
Registry Name: DisableRealtimeMonitoring
Value: 1
ATT&CK ID: Defense Evasion (TA0005)
```

I mapped it to Defense Evasion, because the whole point of this change is to stop Windows Defender from scanning the malware.

![Sigma rule for the Defender registry change](images/sigma-rule-registry-modification.png)

After validating the rule I got the fourth flag, `[REDACTED]` (Q4).

## Level 5: Tools (sample5.exe)

This time Sphinx didn't send a sample to scan. He wrote that `sample5.exe` does all the "heavy lifting" on his back-end server, so he can easily change the protocols it uses and the artifacts it leaves on the host. Instead, he attached `outgoing_connections.log` with the outgoing connections from the victim machine over the last 12 hours and told me to look for something unique or abnormal about how his tool behaves.

![Sphinx's email with outgoing_connections.log](images/sphinx-email-sample5.png)

Most connections in the log went to different destinations, at random times and with different sizes. But one pattern ran through the whole log: every 30 minutes from 09:00 to 21:00, the victim `10.10.15.12` connected to `51.102.10.19` on port 443, and every one of those connections was exactly 97 bytes. A tiny connection of the same size on a fixed schedule looks like C2 beaconing (the implant checking in with its server).

![Outgoing connections log with the 30-minute pattern](images/outgoing-connections-log-beacon.png)

Blocking `51.102.10.19` would just send me back to level 2, and Sphinx had said he could change protocols, so I didn't want the rule to depend on the IP or the port. I added another Sigma rule, this time for **Network Connections**, and matched only the behavior: the size and the frequency (1800 seconds = 30 minutes).

```
Remote IP: Any
Remote Port: Any
Size (bytes): 97
Frequency (seconds): 1800
ATT&CK ID: Command and Control (TA0011)
```

![Sigma rule for the 97-byte beacon](images/sigma-rule-network-connection.png)

The rule worked, and Sphinx's reply had the fifth flag, `[REDACTED]` (Q5). He signed it as "Very Annoyed Sphinx", because now he had to build a brand new tool and learn how to use it all over again.

## Level 6: TTPs (sample6.exe)

For the last round, Sphinx wrote that artifacts or tool detection wouldn't be enough and that I had to focus on his techniques and procedures. He attached `commands.log` with the commands he ran on victims with all his previous samples.

![Sphinx's email with commands.log](images/sphinx-email-sample6.png)

```cmd
dir c:\ >> %temp%\exfiltr8.log
dir "c:\Documents and Settings" >> %temp%\exfiltr8.log
dir "c:\Program Files\" >> %temp%\exfiltr8.log
dir d:\ >> %temp%\exfiltr8.log
net localgroup administrator >> %temp%\exfiltr8.log
ver >> %temp%\exfiltr8.log
systeminfo >> %temp%\exfiltr8.log
ipconfig /all >> %temp%\exfiltr8.log
netstat -ano >> %temp%\exfiltr8.log
net start >> %temp%\exfiltr8.log
```

The commands themselves are just basic discovery: directory listings, local admins, OS version, network config, open connections and running services. What stays the same in every line is how he handles the output: each result gets appended (`>>`) to the same file, `%temp%\exfiltr8.log`. So instead of going after single commands, I added the last Sigma rule for **File Creation and Modification** on that file:

```
File Path: %temp%
File Name: exfiltr8.log
ATT&CK ID: Collection (TA0009)
```

Collection fits because dumping all the results into one local file is data staging (T1074.001 Local Data Staging).

![Sigma rule for exfiltr8.log](images/sigma-rule-file-creation.png)

That was enough for Sphinx to give up. His last email said I'd chased him to the very top of the Pyramid of Pain and gave me the final flag, `[REDACTED]` (Q6).

![Sphinx's final email](images/sphinx-email-final.png)

## Detection Summary

| Level | Sample | What I detected | Where |
|---|---|---|---|
| Hash Values | sample1.exe | MD5 of the file | Manage Hashes |
| IP Addresses | sample2.exe | C2 IP `154.35.10.113` | Firewall Rule Manager (egress deny) |
| Domain Names | sample3.exe | `emudyn.bresonicz.info` | DNS Rule Manager |
| Host Artifacts | sample4.exe | `DisableRealtimeMonitoring` set to 1 | Sigma, Registry Modifications |
| Tools | sample5.exe | 97-byte connection every 1800 s | Sigma, Network Connections |
| TTPs | sample6.exe | `exfiltr8.log` written to `%temp%` | Sigma, File Creation and Modification |

## Timeline

Times come from the email headers in the room (September 5, 2023).

- **09:10** - Sphinx sends `sample1.exe`.
- **10:14** - `sample1.exe` blocked by its MD5 hash. Sphinx sends a recompiled `sample2.exe`.
- **10:58** - C2 IP of `sample2.exe` blocked on the firewall. `sample3.exe` comes from a new IP behind a domain.
- **11:32** - Domain blocked in DNS. Sphinx sends `sample4.exe`.
- **12:23** - Sigma rule for the Defender registry change. Sphinx sends `outgoing_connections.log` for `sample5.exe`.
- **13:02** - Sigma rule for the beacon. Sphinx sends `commands.log` for `sample6.exe`.
- **14:42** - Sigma rule for `exfiltr8.log`. Sphinx gives up.

## Lessons Learned

- A C2 beacon can be detected by its pattern alone. Matching the connection size (97 bytes) and the interval (1800 seconds) was enough, so changing the server IP or port wouldn't get around the rule.
