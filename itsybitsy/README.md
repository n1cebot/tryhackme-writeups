# ItsyBitsy | TryHackMe Writeup

- **Author:** [n1cebot](https://github.com/n1cebot)
- **Platform:** TryHackMe
- **Difficulty:** Medium
- **OS:** Windows
- **Room:** [ItsyBitsy](https://tryhackme.com/room/itsybitsy)
- **Category:** Log Analysis
- **Tools:** Kibana

## Scenario

> During normal SOC monitoring, Analyst John observed an alert on an IDS solution indicating a potential C2 communication from a user Browne from the HR department. A suspicious file was accessed containing a malicious pattern `THM:{ ________ }`. A week-long HTTP connection logs have been pulled to investigate. Due to limited resources, only the connection logs could be pulled out and are ingested into the `connection_logs` index in Kibana.
>
> Our task in this room will be to examine the network connection logs of this user, find the link and the content of the file, and answer the questions.

It's a short ELK room. There's no endpoint data, only HTTP connection logs in Kibana, so the whole investigation comes down to filtering the logs and reading the right fields.

## Questions

- **Q1.** How many events were returned for the month of March 2022?
- **Q2.** What is the IP associated with the suspected user in the logs?
- **Q3.** The user’s machine used a legit windows binary to download a file from the C2 server. What is the name of the binary?
- **Q4.** The infected machine connected with a famous filesharing site in this period, which also acts as a C2 server used by the malware authors to communicate. What is the name of the filesharing site?
- **Q5.** What is the full URL of the C2 to which the infected host is connected?
- **Q6.** A file was accessed on the filesharing site. What is the name of the file accessed?
- **Q7.** The file contains a secret code with the format THM{_____}.

## Initial Triage

All the data is in one index, `connection_logs`, so I worked in Kibana Discover. The first question was about March 2022, so I set an absolute range in the Time Filter (the date picker next to the search bar):

```
Mar 1, 2022 @ 00:00:00.00 → Apr 1, 2022 @ 00:00:00.00
```

The hit counter above the histogram showed `[REDACTED]` (Q1) events for that month.

![Kibana Discover with the time filter set to March 2022](images/kibana-march-2022-hits.png)

## Finding the Suspected Host

There was no `username` field in this index, so I couldn't just search for Browne. Instead I checked which IP addresses the traffic came from. I clicked `source_ip` in the field list on the left, which shows the top values of that field.

![Top values of the source_ip field](images/kibana-source-ip-top-values.png)

There were only two values: `192.166.65.52` with 99.6% and a second IP with just 0.4%.

Instead of taking a 50/50 guess, I started with the second IP, because it had way fewer events and would be much easier to analyze. I clicked the `+` next to it, which added this filter:

```
source_ip: [REDACTED]
```

For the whole of March it returned only 2 hits.

![Discover filtered to the rare source IP, 2 hits](images/kibana-suspect-ip-two-events.png)

The popup only uses a sample of documents (it says "Exists in 500 / 500 records"), so I also checked if there were any other IPs in March by excluding the common one:

```
NOT source_ip: 192.166.65.52
```

It returned the same 2 hits, so there really were only two source IPs in the logs.

## Command and Control

Both events have the same timestamp, Mar 10, 2022 @ 11:23:11 UTC, and both go to `104.23.99.190` on port 80. The first one is a `HEAD` request, the second one is a `GET` request to the same `uri` with a `text/plain` response.

The first thing that caught my eye was the `user_agent` field. It wasn't a browser, it was the name of a Windows tool. I checked Microsoft Docs, which describe it like this: *"[REDACTED] is a command-line tool used to create, download or upload jobs, and to monitor their progress."* So it's a legit Windows binary that can download files, and here it made both requests: `[REDACTED]` (Q3).

![The HEAD request with the host and user_agent fields marked](images/kibana-event-host-user-agent.png)

Then I looked at the `host` field. It seemed suspicious that a system tool like this would connect to `[REDACTED]` (Q4), a file-sharing site.

To investigate it further, I needed the full URL, so I put the `host` and `uri` fields together.

![The same event with the host and uri fields marked](images/kibana-event-host-uri.png)

I opened the URL in the browser inside my VM.

The page showed a single text file titled `[REDACTED]` (Q6), with one line of content: `[REDACTED]` (Q7). That's the `THM` pattern from the IDS alert in the scenario, so the tool really was used to pull a malicious file from the file-sharing site. That makes `[REDACTED]` (Q5) the C2 URL, and `[REDACTED]` (Q2) the IP of the suspected user's machine.

## Timeline

- **Mar 10, 2022 11:23 UTC** - the suspected host downloaded the file with the secret code from the C2 URL on the file-sharing site, using a built-in Windows binary (a `HEAD` and a `GET` request in the same second).

## Lessons learned

- The Top 5 values popup in Kibana is based only on a sample ("Exists in 500 / 500 records"), not on all events, so it can miss rare values. To be sure, it's better to check with a query over the whole time range.
