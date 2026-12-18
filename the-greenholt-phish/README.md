# The Greenholt Phish | TryHackMe Writeup

- **Author:** [n1cebot](https://github.com/n1cebot)
- **Platform:** TryHackMe
- **Difficulty:** Easy
- **OS:** N/A (email sample)
- **Room:** [The Greenholt Phish](https://tryhackme.com/room/phishingemails5fgjlzxc)
- **Category:** Phishing Analysis
- **Tools:** Thunderbird, VirusTotal, who.is, dmarcian

## Scenario

> A sales executive at Greenholt PLC has reported a suspicious email received from a known customer. The message raised several red flags: a generic greeting, an unexpected request for a money transfer, and an unsolicited attachment. According to the employee, this behavior does not align with the customer’s usual communication style. Concerned that the email may be malicious, the message has been escalated to the SOC (Security Operations Center) for further investigation. Your goal is to analyze the provided email sample and determine whether it is legitimate or part of a phishing attempt.

The room gives one `.eml` file. The job is to go through its headers, the sender's domain and the attachment, and decide if it's phishing.

## Questions

- **Q1.** What is the `Transfer Reference Number` listed in the email's Subject line?
- **Q2.** What is the display name of the sender?
- **Q3.** Continue investigating the email headers. What is the sender's email address?
- **Q4.** What email address will receive a reply to this email?
- **Q5.** Begin analyzing the message source. What is the originating IP address of this email?
- **Q6.** Investigate the IP address from the previous question. Who is the owner of the originating IP?
- **Q7.** Run an SPF record check on the Return-Path domain identified in the email headers. What is the full SPF record for this domain?
- **Q8.** Perform a DMARC lookup for the Return-Path domain found in the email headers. What is the complete DMARC record for this domain?
- **Q9.** What is the file name of the attachment found in the email?
- **Q10.** Download the attachment to your virtual environment. Using the `sha256sum` command, what is the `SHA256` hash of the file?
- **Q11.** Investigate the file hash from the previous question using VirusTotal. What is the attachment's file size in `KB`?
- **Q12.** Continue your research on the file. What is the actual file type of the attachment?

## Email Overview

I started by opening `challenge.eml` in Thunderbird. The header view already had everything for the first four questions.

![Suspicious email opened in Thunderbird](images/suspicious-email-overview.png)

The subject line had the Transfer Reference Number `[REDACTED]` (Q1), and the body repeats the same number. The sender's display name was `[REDACTED]` (Q2) and the From address was `[REDACTED]` (Q3).

Replies wouldn't go back to that address though. The Reply-To header pointed to `[REDACTED]` (Q4), a free webmail address on a different domain than the From address. So anyone who just hits Reply ends up writing to whoever controls that mailbox.

The body has most of the red flags from the scenario. The greeting is just "Good day" plus the recipient's email address. The email says funds were sent via SWIFT and that a payment receipt is attached. It's signed by SEC MARINE SERVICES PTE LTD, which doesn't match the sender's domain at all.

## Header Analysis

Next I opened the full message source in Thunderbird (More → View Source). This is the relevant part, with the long `X-YMailISG` blob cut out:

```
X-Atlas-Received: from 10.201.192.162 by atlas125.free.mail.bf1.yahoo.com with http; Wed, 10 Jun 2020 05:58:55 +0000
Return-Path: <[REDACTED]@mutawamarine.com>
Received: from x.x.x.x (EHLO sub.redacted.com)
 by atlas125.free.mail.bf1.yahoo.com with SMTPs; Wed, 10 Jun 2020 05:58:55 +0000
X-Originating-Ip: [x.x.x.x]
Received-SPF: fail (domain of mutawamarine.com does not designate x.x.x.x as permitted sender)
Authentication-Results: atlas125.free.mail.bf1.yahoo.com;
 spf=fail smtp.mailfrom=mutawamarine.com;
 dmarc=unknown
X-Apparently-To: redacted@yahoo.com; Wed, 10 Jun 2020 05:58:55 +0000
X-YMailISG: [snip]
X-Originating-Ip: [x.x.x.x]
Received: from 10.197.41.148  (EHLO sub.redacted.com) (x.x.x.x)
  by mta4212.mail.bf1.yahoo.com with SMTP; Wed, 10 Jun 2020 05:58:54 +0000
Received: from hwsrv-737338.hostwindsdns.com ([[REDACTED]]:51810 helo=mutawamarine.com)
	by sub.redacted.com with esmtp (Exim 4.80)
	(envelope-from <[REDACTED]@mutawamarine.com>)
	id 1jissD-0004g5-Ts
	for webmaster@redacted.org; Wed, 10 Jun 2020 01:02:04 -0400
Reply-To: "[REDACTED]" <[REDACTED]>
From: "[REDACTED]" <[REDACTED]@mutawamarine.com>
To: webmaster@redacted.org
Subject: webmaster@redacted.org your: Transfer Reference Number:([REDACTED])
Date: 09 Jun 2020 22:58:27 -0700
Message-ID: <20200609225823.DFAEAAF31A6B7414@mutawamarine.com>
MIME-Version: 1.0
Content-Type: multipart/mixed;
	boundary="----=_NextPart_000_0012_BDB07B06.81B59493"
```

Every server the email passes through adds its own Received header on top, so I read them from the bottom up. The room redacted the internal relays (`x.x.x.x`, `sub.redacted.com`) and the `X-Originating-Ip` values. The first real external hop was the line where `hwsrv-737338.hostwindsdns.com` handed the email to the Exim relay, which gave me the originating IP `[REDACTED]` (Q5).

That line looks off. The server introduced itself with `helo=mutawamarine.com`, but its hostname looks like a rented server at a hosting company, not a mail server of the company. Higher up, Yahoo's own check already says `spf=fail` for mutawamarine.com, with `dmarc=unknown`.

The Return-Path (the sender address from the SMTP envelope, which is what SPF checks) is the same address as From. So the domain I needed for the SPF and DMARC questions was mutawamarine.com.

## Originating IP

To find out who owns the IP, I looked it up on who.is.

![who.is WHOIS lookup for the originating IP](images/whois-originating-ip.png)

The Organization field showed `[REDACTED]` (Q6). The NetName (`HOSTWINDS-18-2`) and the hostname from the Received header both say Hostwinds, so my guess is the range changed owner after 2020 and WHOIS shows the current one. Either way, the email came from a server at a hosting provider, not from the company's mail server.

## SPF and DMARC

For Q7 and Q8 I looked up the DNS records of mutawamarine.com on dmarcian.

![dmarcian SPF record lookup for the Return-Path domain](images/spf-record-lookup.png)

The SPF record (the list of servers allowed to send email for the domain) was `[REDACTED]` (Q7). A server at a hosting company isn't on that list, which matches the `spf=fail` from the headers.

![dmarcian DMARC record lookup for the Return-Path domain](images/dmarc-record-lookup.png)

The DMARC record was `[REDACTED]` (Q8). One thing to keep in mind: the email is from June 2020 and its headers say `dmarc=unknown`, but today the domain has a DMARC policy. So this lookup shows the domain as it is now, not necessarily how it was when the email was sent.

## Attachment

To get the attachment's name, I went back to View Source and found the MIME part with the attachment:

```
------=_NextPart_000_0012_BDB07B06.81B59493
Content-Type: application/octet-stream; name="[REDACTED]"
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="[REDACTED]"
```

The file name was `[REDACTED]` (Q9). It has the transfer reference number and the word PDF in it, so it's made to look like the payment receipt from the email body. The extension is .CAB though, and the Content-Type is just `application/octet-stream`.

I saved the attachment to `~/Downloads` on the VM and calculated its hash, so I could look it up on VirusTotal:

```bash
ubuntu@tryhackme:~/Downloads$ sha256sum [REDACTED]
[REDACTED]  [REDACTED]
```

The SHA256 hash was `[REDACTED]` (Q10).

I searched for the hash on VirusTotal. The file was already known: 47 out of 61 vendors flagged it as malicious, and the popular threat label was `trojan.msil/loki`.

![VirusTotal detection results for the attachment hash](images/virustotal-detection.png)

The other two answers were in the Details tab, under Basic properties:

![VirusTotal Basic properties of the attachment](images/virustotal-basic-properties.png)

The file size was `[REDACTED]` (Q11). The File type field said `[REDACTED]` (Q12), and Magic, TrID and Magika (which look at the file's content, not its name) all agree. So the .CAB extension doesn't match what the file really is either.

## Verdict

The email is phishing with a malicious attachment:

- The greeting is generic, just the recipient's email address.
- The Reply-To is a free webmail address on a different domain than From.
- It was sent from a hosting provider's server that introduced itself as mutawamarine.com, and SPF failed for it.
- The company in the signature doesn't match the sender's domain.
- The "payment receipt" isn't a PDF, its extension doesn't match its real type, and 47/61 vendors on VirusTotal flag it.

## Lessons Learned

- The HELO name doesn't prove anything about the sender. The server said `helo=mutawamarine.com`, but its hostname in the same Received line was `hwsrv-737338.hostwindsdns.com`. Reading the Received headers from the bottom up and comparing those two values was enough to see the email didn't come from the company.
