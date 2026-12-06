# Carnage | TryHackMe Writeup

- **Author:** [n1cebot](https://github.com/n1cebot)
- **Platform:** TryHackMe
- **Difficulty:** Medium
- **OS:** Windows
- **Room:** [Carnage](https://tryhackme.com/room/c2carnage)
- **Category:** Network Forensics
- **Tools:** Wireshark

## Scenario

> Eric Fischer from the Purchasing Department at Bartell Ltd has received an email from a known contact with a Word document attachment.  Upon opening the document, he accidentally clicked on "Enable Content."  The SOC Department immediately received an alert from the endpoint agent that Eric's workstation was making suspicious connections outbound. The pcap was retrieved from the network sensor and handed to you for analysis.

The room is about one packet capture from an infected workstation. The goal was to follow in Wireshark what happened on the network after the macro was enabled.

## Questions

- **Q1.** What was the date and time for the first HTTP connection to the malicious IP?
- **Q2.** What is the name of the zip file that was downloaded?
- **Q3.** What was the domain hosting the malicious zip file?
- **Q4.** Without downloading the file, what is the name of the file in the zip file?
- **Q5.** What is the name of the webserver of the malicious IP from which the zip file was downloaded?
- **Q6.** What is the version of the webserver from the previous question?
- **Q7.** Malicious files were downloaded to the victim host from multiple domains. What were the three domains involved with this activity?
- **Q8.** Which certificate authority issued the SSL certificate to the first domain from the previous question?
- **Q9.** What are the two IP addresses of the Cobalt Strike servers? Use VirusTotal (the Community tab) to confirm if IPs are identified as Cobalt Strike C2 servers.
- **Q10.** What is the Host header for the first Cobalt Strike IP address from the previous question?
- **Q11.** What is the domain name for the first IP address of the Cobalt Strike server? You may use VirusTotal to confirm if it's the Cobalt Strike server (check the Community tab).
- **Q12.** What is the domain name of the second Cobalt Strike server IP? You may use VirusTotal to confirm if it's the Cobalt Strike server (check the Community tab).
- **Q13.** What is the domain name of the post-infection traffic?
- **Q14.** What are the first eleven characters that the victim host sends out to the malicious domain involved in the post-infection traffic?
- **Q15.** What was the length for the first packet sent out to the C2 server?
- **Q16.** What was the Server header for the malicious domain from the previous question?
- **Q17.** The malware used an API to check for the IP address of the victim’s machine. What was the date and time when the DNS query for the IP check domain occurred?
- **Q18.** What was the domain in the DNS query from the previous question?
- **Q19.** Looks like there was some malicious spam (malspam) activity going on. What was the first MAIL FROM address observed in the traffic?
- **Q20.** How many packets were observed for the SMTP traffic?

## Initial Triage

The room provides one packet capture file:

```bash
ubuntu@ip-10-114-158-149:~/Desktop/Analysis$ ls -la
total 54728
drwxrwxr-x 2 ubuntu ubuntu     4096 Nov 24  2021 .
drwxr-xr-x 3 ubuntu ubuntu     4096 Nov 24  2021 ..
-rw-r--r-- 1 ubuntu ubuntu 56029783 Sep 24  2021 carnage.pcap
```

After opening it in Wireshark, I changed the Time Display Format (View → Time Display Format) to **UTC Date and Time of Day**, so the Time column shows dates instead of seconds since the beginning of the capture. All times below are in UTC.

## Initial Access: The Zip Download

To find the first web traffic from the workstation, I used the `http` display filter and checked the first packet.

```
http
```

![First HTTP request in the capture](images/wireshark-http-first-request.png)

The first HTTP request in the capture was a GET from 10.9.23.102 (Eric's workstation) to 85.187.128.24 for a zip file. A zip download as the very first HTTP request from a host that had just run a macro looked like the payload, so I treated 85.187.128.24 as the malicious IP. The request was sent at `[REDACTED]` (Q1), and the downloaded file was `[REDACTED]` (Q2).

In the packet details, the HTTP section showed the Host header with the domain hosting the file: `[REDACTED]` (Q3).

![HTTP details of the zip request](images/wireshark-zip-request-http-details.png)

Next, I followed the HTTP stream (right-click → Follow → HTTP Stream) to see the server's response.

![HTTP stream of the zip download](images/follow-http-stream-zip-download.png)

The response body starts with `PK`, the zip file signature. Zip archives keep the names of the files inside in plain text in their headers, so I could read the name without downloading anything: `[REDACTED]` (Q4).

The web server name was in the `server` response header: `[REDACTED]` (Q5). That header didn't include a version, so the room was actually asking for the PHP version from the `x-powered-by` header: `[REDACTED]` (Q6).

## More Downloads over HTTPS

The question said more malicious files were downloaded from multiple domains. I already had one, so I looked for other GET requests sent by the victim:

```
http.request.method=="GET" && ip.src==10.9.23.102
```

![GET requests from the victim](images/wireshark-http-get-from-victim.png)

Apart from the zip, I didn't see any other file downloads here. After a bit of thinking, I decided to check the HTTPS traffic instead. `tls.handshake.type==1` shows only Client Hello messages, the first message a client sends when it opens a TLS connection:

```
tls.handshake.type==1 && ip.src==10.9.23.102
```

![All Client Hello messages from the victim](images/wireshark-tls-client-hello-all.png)

This returned 181 Client Hello messages. I tried to think of a way to cut that number down, but nothing came to mind, so I checked the hint from TryHackMe.

> Check HTTPS traffic. Narrow down the timeframe from 16:45:11 to 16:45:30.

I added this time window to my filter:

```
tls.handshake.type==1 && ip.src==10.9.23.102 && (frame.time>="2021-09-24 16:45:11" && frame.time<="2021-09-24 16:45:30")
```

![Client Hello messages in the hint's time window](images/wireshark-tls-client-hello-timeframe.png)

Only 5 packets were left, so I checked all of them. In each Client Hello I looked at the Server Name field (SNI), which holds the domain the client wants to connect to and is sent in plain text.

![Server Name of the five Client Hello messages](images/tls-sni-five-client-hellos.png)

Two of them were Microsoft/Windows domains (`self.events.data.microsoft.com` and `client.wns.windows.com`), which is normal on a Windows machine. The other three were unrelated external sites, so I marked them as the suspicious ones: `[REDACTED]` (Q7).

To find out who issued the certificate for the first of these domains, I followed the TCP stream of the first packet (Follow → TCP Stream). In TLS 1.2 the certificate isn't encrypted, so the name of the certificate authority was right there in the stream: `[REDACTED]` (Q8).

![Certificate in the TCP stream](images/follow-tcp-stream-certificate.png)

## Command and Control: Cobalt Strike

For a moment I wondered where to start, but then I came up with an idea. C2 traffic usually means a lot of HTTP GET/POST requests from the infected host, so I looked for the IPs that received the most requests. I used the `http.request` filter, opened Statistics → Conversations → IPv4 tab with **Limit to display filter** checked, and sorted the list by packet count.

```
http.request
```

![IPv4 conversations for HTTP requests](images/conversations-ipv4-http-requests.png)

That left me with 5 IP addresses, so I checked them one by one on VirusTotal. The first one, `[REDACTED]` (Q9), had a comment in the Community tab identifying it as a Cobalt Strike C2 server.

![VirusTotal comment for the first C2 IP](images/virustotal-community-first-c2.png)

The remaining 4 addresses weren't linked to Cobalt Strike. That made me think the other C2 server might use HTTPS instead of HTTP. I did the same thing in Conversations, but with the Client Hello filter:

```
tls.handshake.type==1
```

![IPv4 conversations for Client Hello messages](images/conversations-ipv4-tls-client-hello.png)

This returned a lot more results (81 conversations), so I started checking them from the highest packet count. The first three weren't linked to Cobalt Strike, but the fourth one, `[REDACTED]` (Q9), turned out to be a Cobalt Strike C2 server.

![VirusTotal comment for the second C2 IP](images/virustotal-community-second-c2.png)

Next, I filtered all HTTP traffic to and from the first C2 IP:

```
http && ip.addr==[REDACTED]
```

![HTTP traffic with the first C2 IP](images/wireshark-http-first-c2-ip.png)

The first request was `GET /spfooh/cacerts.crl`, and its Host header was `[REDACTED]` (Q10).

![Host header of the first C2 request](images/first-c2-request-host-header.png)

So the request was made to look like a normal certificate revocation list (CRL) download, but it actually went to the Cobalt Strike IP.

To get the domain names of both C2 servers, I searched for DNS responses pointing to their IPs. The `dns.a` filter looks for DNS answers with a given IP, so it shows which domain pointed to it:

```
dns.a==[REDACTED]
```

It returned only one packet, a DNS response for `[REDACTED]` (Q11).

![DNS response for the first C2 IP](images/dns-a-record-first-c2.png)

Then I changed the IP in the filter to the second C2 server:

```
dns.a==[REDACTED]
```

This time the domain was `[REDACTED]` (Q12).

![DNS response for the second C2 IP](images/dns-a-record-second-c2.png)

## Post-Infection Traffic

I went back to the `http` filter to look for anything else suspicious after the initial infection. This time I noticed a series of POST requests from the victim to 208.91.128.6. I had already checked this IP on VirusTotal earlier, and it wasn't flagged as Cobalt Strike.

All the URIs started with the same string, and the rest looked like Base64 (a lot of them ended with `=` or `==`). The timestamps were also interesting: a new POST went out about every 25 seconds.

The Host header of the first POST (packet 3822) gave me the domain: `[REDACTED]` (Q13).

![POST requests of the post-infection traffic](images/http-post-beacons-details.png)

The first eleven characters the victim sent were the beginning of the Request URI, the same string that every POST started with: `[REDACTED]` (Q14). The Length column of that packet (the size of the whole frame) showed `[REDACTED]` (Q15).

To see the response, I followed the HTTP stream of packet 3822. The `Server` header was `[REDACTED]` (Q16).

![HTTP stream of the first POST](images/follow-http-stream-post-infection.png)

## IP Check

The question said the malware used an API to check the victim's IP address, so I filtered DNS packets for the string "api":

```
dns contains "api"
```

![DNS packets containing "api"](images/dns-contains-api.png)

It returned 10 packets. Apart from `api.msn.com`, all of them were queries and responses for `[REDACTED]` (Q18), a free public IP lookup service. The first query for it was sent at `[REDACTED]` (Q17), and the host repeated it a few more times until 17:02.

## Malspam

To find the sender addresses, I filtered for the SMTP `MAIL` command (`MAIL FROM:` sets the sender address of an email):

```
smtp.req.command=="MAIL"
```

![SMTP MAIL FROM commands](images/smtp-mail-from.png)

The first MAIL FROM address was `[REDACTED]` (Q19). The other MAIL FROM commands I could see used different sender addresses and went to a few different mail servers.

Finally, I used the `smtp` filter and checked the Displayed counter at the bottom of the window: `[REDACTED]` (Q20) packets.

![All SMTP packets](images/smtp-filter-packet-count.png)

In this list I could also see `AUTH LOGIN` and `DATA` commands to the same mail servers, so the infected workstation was logging in to them and sending emails.

## Timeline (UTC, 2021-09-24)

- `[REDACTED]` (Q1): first HTTP request, the workstation downloads a zip file from 85.187.128.24.
- 16:45:11 to 16:45:25: Client Hello messages to the three domains used to download more malicious files.
- 16:46:16: first POST to 208.91.128.6 (post-infection traffic), then a new one about every 25 seconds.
- 16:53:28: DNS response for the second Cobalt Strike domain.
- 16:55: first HTTP request to the first Cobalt Strike server, disguised as a CRL download.
- `[REDACTED]` (Q17): first DNS query for the IP check service, repeated until 17:02.
- 17:02 onwards: malspam, the workstation logs in to several mail servers over SMTP and sends emails.

## Lessons Learned

- I needed the hint to find the HTTPS downloads. They happened shortly after the zip, so next time I'll check what the host did right after the first malicious event.
- The Host header doesn't have to match where the request actually goes. Here it looked like a normal CRL download, but it went to the C2 server.
