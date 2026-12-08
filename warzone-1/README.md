# Warzone 1 | TryHackMe Writeup

- **Author:** [n1cebot](https://github.com/n1cebot)
- **Platform:** TryHackMe
- **Difficulty:** Medium
- **OS:** Windows
- **Room:** [Warzone 1](https://tryhackme.com/room/warzoneone)
- **Category:** Network Forensics, Threat Intelligence
- **Tools:** Wireshark, Brim, VirusTotal

## Scenario

> You work as a Tier 1 Security Analyst L1 for a Managed Security Service Provider (MSSP). Today you're tasked with monitoring network alerts.
>
> A few minutes into your shift, you get your first network case: **Potentially Bad Traffic** and **Malware Command and Control Activity detected**.  Your race against the clock starts. Inspect the PCAP and retrieve the artifacts to confirm this alert is a true positive.
>
> Your tools:
> - Brim
> - Network Miner
> - Wireshark

The room is about triaging an IDS alert from a single PCAP. Starting from one C2 alert, the goal is to confirm it's a true positive and trace back what happened on the infected host.

## Questions

- **Q1.** What was the alert signature for **Malware Command and Control Activity Detected**?
- **Q2.** What is the source IP address?
- **Q3.** What IP address was the destination IP in the alert?
- **Q4.** Still in VirusTotal, under **Community**, what threat group is attributed to this IP address?
- **Q5.** What is the malware family?
- **Q6.** Do a search in VirusTotal for the domain from question 4. What was the majority file type listed under **Communicating Files**? *[the question about the domain was removed from the room, more on that in the Threat Intel section]*
- **Q7.** Inspect the web traffic for the flagged IP address; what is the **user-agent** in the traffic?
- **Q8.** Retrace the attack; there were multiple IP addresses associated with this attack. What were two other IP addresses?
- **Q9.** What were the file names of the downloaded files?
- **Q10.** Inspect the traffic for the first downloaded file from the previous question. Two files will be saved to the same directory. What is the full file path of the directory and the name of the two files?
- **Q11.** Now do the same and inspect the traffic from the second downloaded file. Two files will be saved to the same directory. What is the full file path of the directory and the name of the two files?

## Data

The room gives one packet capture, `Zone1.pcap`, on the Desktop of the room's VM, next to a `Tools` folder.

```bash
ubuntu@ip-10-113-182-125:~/Desktop$ ls -la
total 1256
drwxr-xr-x  3 ubuntu ubuntu    4096 Apr 29  2022 .
drwxr-xr-x 22 ubuntu ubuntu    4096 Sep 12 20:25 ..
drwxrwxr-x  3 ubuntu ubuntu    4096 Sep 28  2021 Tools
-rw-rw-r--  1 ubuntu ubuntu 1273540 Apr 29  2022 Zone1.pcap
```

## Triage of the C2 Alert

I opened the PCAP in Brim first, because it runs Suricata on the capture and shows the alerts right away. I ran a simple query to get only the alerts from the category in the case:

```
event_type=="alert" alert.category=="Malware Command and Control Activity Detected"
```

![Brim showing the C2 alerts with signature, source and destination IP](images/brim-c2-alert-query.png)

All the alerts in the result have the same signature, `[REDACTED]` (Q1).

From the same query I could read the source IP in the `src_ip` field, `[REDACTED]` (Q2). It's a private address, so it's a host inside the client's network and probably the infected one. The `dest_ip` field gives the external IP it was talking to on port 80, `[REDACTED]` (Q3).

## Threat Intel on the C2 IP

Next I looked up the destination IP on VirusTotal. 12 out of 89 vendors flag it as malicious.

The question says "still in VirusTotal", even though no earlier question uses it, so I just opened the **Community** tab for this IP. There's no "threat group" field there, but the IP is part of 10 community graphs and four of them have the same group name in the title. So the threat group is `[REDACTED]` (Q4). These graphs are made by VirusTotal users, so it's a community attribution, not an official one.

![VirusTotal Community tab for the C2 IP](images/virustotal-c2-ip-community.png)

The graph names also include the malware family, and it's the same name as in the alert signature from Q1: `[REDACTED]` (Q5).

Q6 was the confusing one. It asks to search for "the domain from question 4", but question 4 is about the threat group and no question in the room gives a domain. I couldn't figure out which domain they meant, so I tried the file types from the **Communicating Files** list of the C2 IP one by one until `[REDACTED]` (Q6) was accepted. Most of the files on that list were `Win32 EXE`, so this answer didn't come from the data, I got it by trial and error.

To find out what went wrong, I checked an older writeup of this room. Turns out the room used to have a different question 4: "Inspect the IP address in VirusTotal. Under Relations > Passive DNS Replication, which domain has the most detections?" That question was removed, but "Still in VirusTotal" and "the domain from question 4" were never updated.

So I opened **Relations > Passive DNS Replication** for the C2 IP. `fidufagios.com` is there with 15/92 detections, but it's not the top one anymore, for example `gomisacar.com` now has 16/92. Detection counts in VirusTotal change over time, so the old answer doesn't have to match today's numbers. What convinced me it's the right domain is that it's the same one as in the `Host` header of the C2 requests in the PCAP (see the C2 Traffic section).

![Passive DNS Replication for the C2 IP](images/virustotal-c2-ip-passive-dns.png)

Then I searched for `fidufagios.com` itself. Its **Communicating Files** list has 9 files and 8 of them are `[REDACTED]` (Q6), so with the right domain the answer matches the data.

![VirusTotal Communicating Files for fidufagios.com](images/virustotal-domain-communicating-files.png)

## C2 Traffic

To see what the infected host actually sent to the C2 IP, I switched to Wireshark and filtered the HTTP traffic going there:

```
http && ip.dst==[REDACTED]
```

![Wireshark HTTP requests to the C2 IP](images/wireshark-http-to-c2-ip.png)

The first request is `GET /r?x=...`. After that the host keeps sending `GET /m?x=...` and `GET /p?x=...` with the same parameter every few seconds, which looks like C2 beaconing.

I opened the first request and checked its HTTP headers in the packet details. The `Host` header is `fidufagios.com`, the domain from the removed question. The `User-Agent` isn't a browser at all: `[REDACTED]` (Q7). The request also got a response (frame 1481), so the C2 server was up.

![HTTP headers of the first C2 request](images/wireshark-c2-request-headers.png)

## Finding the Other IPs

The room said more IPs were involved, so I went back to Brim and listed all HTTP connections. I kept only the source IP, destination IP and user agent, and removed the duplicates to have a clearer view of the traffic:

```
_path=="http" | cut id.orig_h, id.resp_h, user_agent | sort | uniq
```

![Brim HTTP connections with user agents](images/brim-http-user-agents.png)

Three rows had a suspicious user agent. One of them was the C2 IP I already investigated, with the user agent from Q7. The other two used `[REDACTED]` (Q6) as the user agent, which isn't what a browser would send. I checked both IPs on VirusTotal and both were flagged as malicious, which only confirmed my suspicions. So the two other IPs are `[REDACTED]` (Q8).

## The Downloaded Files

To find out what was downloaded, I went back to Wireshark and filtered the GET requests from the infected host to the first IP:

```
http.request.method=="GET" && ip.src==[REDACTED] && ip.dst==[REDACTED]
```

![GET request to the first IP](images/wireshark-get-first-download.png)

The request was just `GET /`, so the Request-URI didn't say anything about the file. I followed the HTTP stream (right click > Follow > HTTP Stream) and found the name in the response headers. `Content-Disposition: attachment; filename=...` tells the client what name to save the file under, and here it gave the first file name, `[REDACTED]` (Q9).

![Follow HTTP Stream for the first download](images/wireshark-follow-stream-first-download.png)

For the second IP I used the same filter, only with a different destination IP. This time the file name was right in the Request-URI, `[REDACTED]` (Q9).

![GET request to the second IP](images/wireshark-get-second-download.png)

To see what the first file does, I went back to its packet and followed the HTTP stream again. The file is binary, but while scrolling through it I noticed readable strings with Windows paths. They show the directory and the two files that get saved there: `[REDACTED]` (Q10).

![Readable strings in the first downloaded file](images/strings-first-download-paths.png)

I did the same with the second download, and its strings also show a directory with two files: `[REDACTED]` (Q11). One is an `.exe` and the other one is passed to it as an argument. The name of the `.exe` matches the user agent from the C2 traffic (Q7), so it looks like this file is what talks to the C2 server. Right before the command line there's also `Software\Microsoft\Windows\CurrentVersion\Run`, so it looks like the file also sets up a Run key to start again after every logon.

![Readable strings in the second downloaded file](images/strings-second-download-paths.png)

## Verdict

The alert is a true positive. The internal host downloaded two files from two other malicious IPs over plain HTTP. One of them drops an executable with the same name as the C2 user agent and a Run key for it. A few minutes later the host started beaconing to the C2 IP, and the C2 server was answering.

## Timeline

Times are in UTC. The alert times come from Brim. For the downloads and the first C2 request I took the relative time from Wireshark and added it to the start of the capture, which Brim shows as 22:37:32.

- **22:37** - capture starts
- **22:38** - the infected host downloads the first file (`GET /`) from the first of the two extra IPs
- **22:38** - about two seconds later, it downloads the second file from the other IP
- **22:42** - first request to the C2 IP (`GET /r?x=...`) with the unusual user agent
- **22:42-22:43** - `GET /m?x=` and `GET /p?x=` requests every few seconds
- **22:43** - the C2 alerts I saw in Brim (22:43:06 to 22:43:17)
- **22:43** - capture ends

## Lessons learned

- The C2 traffic has a clear rhythm: `GET /m?x=`, then `GET /p?x=` about 1.3 s later, repeated every ~5.5 s, always as 220-byte frames with the same `x=` value. That's enough to spot it without the IP or the signature.
- A download doesn't need a file name in the URL. The first file came from a plain `GET /` and its name was only in the `Content-Disposition` header, so filtering URIs by file extension would miss it.
- The dropper's persistence was visible straight from the PCAP. Readable strings in the followed stream showed the install path and a `Software\Microsoft\Windows\CurrentVersion\Run` value with the full command line.
