# Warzone 2 | TryHackMe Writeup

- **Author:** [n1cebot](https://github.com/n1cebot)
- **Platform:** TryHackMe
- **Difficulty:** Medium
- **OS:** Windows
- **Room:** [Warzone 2](https://tryhackme.com/room/warzonetwo)
- **Category:** Network Forensics, Threat Intelligence
- **Tools:** Brim, Wireshark, VirusTotal

## Scenario

> You work as a Tier 1 Security Analyst L1 for a Managed Security Service Provider (MSSP). Again, you're tasked with monitoring network alerts.
>
> An alert triggered: **Misc activity**, **A Network Trojan Was Detected**, and **Potential Corporate Privacy Violation**.
>
> The case was assigned to you. Inspect the PCAP and retrieve the artifacts to confirm this alert is a true positive.
>
> Your tools:
> - Brim
> - Network Miner
> - Wireshark

The room is about triaging IDS alerts from one pcap: find out what triggered them, get the downloaded file and check what other suspicious domains the host talked to.

## Questions

- **Q1.** What was the alert signature for **A Network Trojan was Detected**?
- **Q2.** What was the alert signature for **Potential Corporate Privacy Violation**?
- **Q3.** What was the IP to trigger either alert?
- **Q4.** Provide the full URI for the malicious downloaded file.
- **Q5.** What is the name of the payload within the cab file?
- **Q6.** What is the user-agent associated with this network traffic?
- **Q7.** What other domains do you see in the network traffic that are labelled as malicious by VirusTotal?
- **Q8.** There are IP addresses flagged as **Not Suspicious Traffic**. What are the IP addresses?
- **Q9.** For the first IP address flagged as Not Suspicious Traffic. According to VirusTotal, there are several domains associated with this one IP address that was flagged as malicious. What were the domains you spotted in the network traffic associated with this IP address?
- **Q10.** Now for the second IP marked as Not Suspicious Traffic. What was the domain you spotted in the network traffic associated with this IP address?

## Data

The room provides one packet capture file:

```bash
ubuntu@ip-10-113-184-100:~/Desktop$ ls -la
total 6636
drwxr-xr-x  3 ubuntu ubuntu    4096 Apr 29  2022 .
drwxr-xr-x 22 ubuntu ubuntu    4096 Sep 12 23:25 ..
drwxrwxr-x  3 ubuntu ubuntu    4096 Sep 28  2021 Tools
-rw-rw-r--  1 ubuntu ubuntu 6781957 Apr 29  2022 Zone2.pcap
```

## Initial Triage: The Alerts

I started with Brim, because it shows the IDS alerts from the pcap right away. To find the alert from the first category, I ran a query that filters on `alert.category`:

```
event_type=="alert" alert.category=="A Network Trojan was detected"
```

![Brim alert in the A Network Trojan was detected category](images/brim-alert-network-trojan.png)

There was only one alert in this category. Its signature was `[REDACTED]` (Q1).

For the second alert I ran the same query, just with the other category:

```
event_type=="alert" alert.category=="Potential Corporate Privacy Violation"
```

![Brim alert in the Potential Corporate Privacy Violation category](images/brim-alert-privacy-violation.png)

Again one alert, with the signature `[REDACTED]` (Q2).

When I put both results next to each other, it turned out they were from the same connection: same timestamp (2020-06-03 22:47:42), the same external IP on source port 80 and `10.6.3.102` on port 49517. Source port 80 means the alerts fired on the HTTP response, so the "source" here is the web server that sent the file, and `10.6.3.102` is the internal host that downloaded it. The IP that triggered both alerts was `[REDACTED]` (Q3).

![Both alerts with the same source IP](images/brim-alerts-source-ip.png)

## The Download

To look at the HTTP traffic itself, I opened the pcap in Wireshark and filtered for HTTP packets with that IP:

```
http && ip.addr==[REDACTED]
```

![Wireshark HTTP traffic to and from the server](images/wireshark-http-filter.png)

Only two packets: frame 6, a GET request from `10.6.3.102` for a `.cab` file from a PHP script, and frame 415, the `200 OK` response.

In the details of the GET request Wireshark shows the whole URI as `[Full request URI]`. I copied it to CyberChef and defanged it with the Defang URL recipe. The full URI was `[REDACTED]` (Q4).

![Full request URI in the GET request](images/wireshark-full-request-uri.png)

![URI defanged in CyberChef](images/cyberchef-defang-url.png)

The same request (frame 6) also has the User-Agent header, which was `[REDACTED]` (Q6).

![User-Agent header in the GET request](images/wireshark-user-agent.png)

## The Payload

To get the file, I exported it from the pcap in Wireshark with **File → Export Objects → HTTP**. It was saved as `fxla.php%3fl=gap1.cab`.

The question asked about the payload inside the cab, so I listed its contents with `7z l` (list only, no extraction):

```bash
ubuntu@ip-10-113-184-100:~/Downloads$ ls
'fxla.php%3fl=gap1.cab'
ubuntu@ip-10-113-184-100:~/Downloads$ 7z l fxla.php%3fl\=gap1.cab

7-Zip [64] 16.02 : Copyright (c) 1999-2016 Igor Pavlov : 2016-05-21
p7zip Version 16.02 (locale=C.UTF-8,Utf16=on,HugeFiles=on,64 bits,2 CPUs AMD EPYC 7571 (800F12),ASM,AES-NI)

Scanning the drive for archives:
1 file, 311808 bytes (305 KiB)

Listing archive: fxla.php%3fl=gap1.cab

--
Path = fxla.php%3fl=gap1.cab
Open WARNING: Can not open the file as [Cab] archive
Type = PE
WARNING = Checksum error
Physical Size = 311808
CPU = x86
Characteristics = Executable DLL 32-bit
Created = 2020-06-03 08:20:43
Headers Size = 1024
Checksum = 368470
Name = [REDACTED]
[snip]
Comment = FileVersion: 4.8.8.536
ProductVersion: 4.8.8.536
CompanyName: Station RiseQuiet
FileDescription: LetMine
LegalCopyright: © 2019 Station RiseQuiet Corporation. All rights reserved.
OriginalFilename: [REDACTED]
ProductName: Station RiseQuiet LetMine

   Date      Time    Attr         Size   Compressed  Name
------------------- ----- ------------ ------------  ------------------------
2020-06-03 08:20:43 .....       209920       209920  .text
2020-06-03 08:20:43 .....        66560        66560  .rdata
2020-06-03 08:20:43 .....        20480        20480  .data
                    .....         1444         1444  .rsrc/version.txt
                    .....          346          346  .rsrc/MANIFEST/2
2020-06-03 08:20:43 .....        12288        12288  .reloc
2020-06-03 08:20:43 .....          278          278  .rsrc_1
------------------- ----- ------------ ------------  ------------------------
2020-06-03 08:20:43             311316       311316  7 files

Warnings: 2
```

Turns out it isn't a cab file at all. 7-Zip couldn't open it as a Cab archive (`Can not open the file as [Cab] archive`) and read it as a PE file instead: `Type = PE`, `Characteristics = Executable DLL 32-bit`. So there's nothing inside the "cab", the downloaded file is the payload itself: a 32-bit Windows DLL with a `.cab` extension, which makes it look like an archive instead of an executable. That also explains why the alerts fired.

The "7 files" at the bottom aren't files from an archive, they're the DLL's sections (`.text`, `.rdata`, `.data`...). The DLL's real name is in its headers, in both `Name` and `OriginalFilename`: `[REDACTED]` (Q5).

## Other Malicious Domains

For Q7 I needed domains that are in the pcap and flagged as malicious on VirusTotal. I started from the downloaded file, because VirusTotal shows which domains a sample contacted when it was run in a sandbox. First I got its SHA256 hash:

```bash
ubuntu@ip-10-113-184-100:~/Downloads$ sha256sum fxla.php%3fl\=gap1.cab
3769a84dbe7ba74ad7b0b355a864483d3562888a67806082ff094a56ce73bf7e  fxla.php%3fl=gap1.cab
```

and searched for it on VirusTotal:

![VirusTotal detection for the downloaded DLL](images/virustotal-file-detection.png)

55 out of 67 vendors flagged it as malicious, and the file name on VirusTotal was the same one 7-Zip showed. In the Relations tab, under Contacted Domains, there were six domains:

![Domains contacted by the DLL on VirusTotal](images/virustotal-contacted-domains.png)

To check which of them were in the pcap, I listed all unique DNS queries in Brim. `count() by query` groups the DNS log by the domain name and `sort -r` puts the highest count on top:

```
_path=="dns" | count() by query | sort -r
```

![Unique DNS queries with their count](images/brim-dns-query-count.png)

All six contacted domains were in the DNS log. Five of them have detections on VirusTotal (`msnbot-207-46-194-33.search.msn.com` has 0/89), so I wasn't sure which ones the question wanted. The example answer format in the question had two domains, so I just took the two with the highest count in the DNS log. It was a guess, but it was accepted: `[REDACTED]` (Q7).

## The "Not Suspicious Traffic" IPs

The last three questions are about alerts in the Not Suspicious Traffic category. To get the unique IPs, I grouped these alerts by source IP, destination IP and category:

```
event_type=="alert" alert.category=="Not Suspicious Traffic" | count() by src_ip, dest_ip, alert.category
```

![Not Suspicious Traffic alerts grouped by IP](images/brim-not-suspicious-alerts.png)

I got two external IPs, both with `10.6.3.102` as the destination: 10 alerts for the first one and 1 for the second. In numerical order they were `[REDACTED]` (Q8).

I checked the first IP on VirusTotal, in the Relations tab under Passive DNS Replication (domains that resolved to this IP at some point). Three of them had detections:

![Passive DNS for the first IP on VirusTotal](images/virustotal-ip-passive-dns.png)

To see if they were in the pcap, I searched the DNS log for the IP. Without a field name Brim looks for the value in every field, so this finds DNS responses that have the IP in `answers`:

```
_path=="dns" [REDACTED]
```

![DNS queries that resolved to the first IP](images/brim-dns-first-ip.png)

All three domains from VirusTotal were there: `[REDACTED]` (Q9).

For the second IP I ran the same query, just with the second IP:

```
_path=="dns" [REDACTED]
```

![DNS query that resolved to the second IP](images/brim-dns-second-ip.png)

This time there was only one DNS query with this IP in the answer. The domain was `[REDACTED]` (Q10).

## Verdict

I'd say the alert is a true positive. `10.6.3.102` downloaded a 32-bit DLL pretending to be a `.cab` file, VirusTotal flags that DLL as malicious (55/67), and the same host also made DNS queries for several other domains flagged on VirusTotal.

## Timeline

Times as shown in Brim (2020-06-03).

- **22:47**: `10.6.3.102` requests the fake `.cab` file over HTTP. Both alerts fire on the server's response.
- **23:10**: DNS query for the domain that resolves to the second "Not Suspicious Traffic" IP.
- **23:12-23:13**: first DNS queries for the three domains that resolve to the first "Not Suspicious Traffic" IP.
- **23:18-23:33**: one of these domains is queried again about every 5 minutes, until the end of the capture.

## Lessons learned

- A fixed interval gives away a check-in even in DNS. One domain tied to the first "Not Suspicious Traffic" IP was queried every 5 minutes (23:13, 23:18, 23:23, 23:28, 23:33).
- The extension in the URL means nothing. The `.cab` was a 32-bit DLL, and `7z l` showed it right away (`Type = PE`), along with the DLL's original name.
