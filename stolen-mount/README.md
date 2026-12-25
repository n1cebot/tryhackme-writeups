# Stolen Mount | TryHackMe Writeup

- **Author:** [n1cebot](https://github.com/n1cebot)
- **Platform:** TryHackMe
- **Difficulty:** Easy
- **Room:** [Stolen Mount](https://tryhackme.com/room/hfb1stolenmount)
- **Category:** Network Forensics
- **Tools:** Wireshark, CrackStation

## Scenario

> An intruder has infiltrated our network and targeted the NFS server where the backup files are stored. A classified secret was accessed and stolen. The only trace left behind is a packet capture (PCAP) file recorded during the incident. Your mission, should you accept it, is to discover the contents of the stolen data.

It's a short room with a single PCAP. I had to find the stolen files in the NFS traffic and get them out of the capture.

## Goal

Find the flag hidden in the stolen data.

## Initial Triage

The room gives one packet capture recorded during the incident, `challenge.pcapng`:

```bash
ubuntu@ip-10-114-179-32:~/Desktop$ ls -la
total 80
drwxr-xr-x  2 ubuntu ubuntu  4096 Mar  6  2025 .
drwxr-xr-x 20 ubuntu ubuntu  4096 Oct  1 17:39 ..
-rw-rw-r--  1 ubuntu ubuntu 66604 Mar  6  2025 challenge.pcapng
-rwxrwxr-x  1 ubuntu ubuntu   166 Feb 27  2022 mate-terminal.desktop
```

The scenario says the data was stolen from an NFS server, so I opened the file in Wireshark and started by filtering for NFS packets that carry data:

```
nfs.data
```

![Wireshark packet list filtered with nfs.data](images/wireshark-nfs-data-filter.png)

That left me with only 4 packets. The first two (8 and 11) were `EXCHANGE_ID` calls, which the client sends when it connects, so there was no file content in them. The other two (214 and 286) were `READ_PLUS` replies, so the server was sending back the content of a file. Those were the ones I checked.

## Stolen Files in the NFS Traffic

Packet 214 contained a small text file. It had the label "Archive Password", then an MD5 hash, and even "(md5)" at the end.

![Packet 214 with the archive password hash](images/wireshark-packet-214-archive-password.png)

The reply came from `10.10.119.157` on port 2049 (the NFS port), so that was the NFS server, and `172.16.175.128` was the client reading the files.

Because of the "Archive Password" label, I expected the other reply to be the archive itself. As I thought, the file data in packet 286 started with `PK`, which meant it was a ZIP file. The name of the file inside, `secrets.png`, was also readable in the packet bytes.

![Packet 286 with the PK header of the ZIP file](images/wireshark-packet-286-zip-header.png)

## Cracking the Archive Password

To open the archive I needed the plaintext password, so I copied the MD5 hash from packet 214 and used CrackStation (an online lookup for known hashes) to crack it. It found an exact match: `[REDACTED]`.

![CrackStation result for the MD5 hash](images/crackstation-md5-result.png)

## Recovering the Stolen Data

Next, I exported the ZIP file from packet 286 to the VM using `Export Packet Bytes...` in Wireshark (the `contents` field, which holds only the file itself), and named it `archive.zip`.

I ran `file` on it to check that the export was fine:

```bash
ubuntu@ip-10-114-179-32:~/Downloads$ ls
archive.zip
ubuntu@ip-10-114-179-32:~/Downloads$ file archive.zip
archive.zip: Zip archive data, at least v2.0 to extract, compression method=deflate
```

It was, so I unzipped it with the cracked password:

```bash
ubuntu@ip-10-114-179-32:~/Downloads$ unzip archive.zip
Archive:  archive.zip
[archive.zip] secrets.png password:
  inflating: secrets.png
ubuntu@ip-10-114-179-32:~/Downloads$
ubuntu@ip-10-114-179-32:~/Downloads$ ls
archive.zip  secrets.png
```

The password worked and I got the `secrets.png` file. It turned out to be a QR code, so I loaded it into CyberChef and used the `Parse QR Code` operation. That finally got me the flag: `[REDACTED]`.

![CyberChef parsing the QR code from secrets.png](images/cyberchef-parse-qr-code.png)

## Timeline

The screenshots above show seconds since the start of the capture. For the timeline I changed the time format in Wireshark (`View` > `Time Display Format` > `UTC Date and Time of Day`) to get the real dates and times. All times are in UTC.

- **2025-03-06 16:27:45** - `172.16.175.128` connects to the NFS server at `10.10.119.157`.
- **2025-03-06 16:28:17** - The client reads the file with the archive password hash.
- **2025-03-06 16:28:31** - The client reads the password-protected ZIP with `secrets.png` inside.

## Lessons learned

- A password on a ZIP doesn't hide the file names. `secrets.png` was readable in packet 286 before I cracked the password, so a PCAP can show what was stolen even if the archive can't be opened.
- The `nfs.data` filter doesn't only match file content. Wireshark uses the same field for the client ID in `EXCHANGE_ID`, which is why packets 8 and 11 showed up too. The operation in the Info column (`READ_PLUS` here) shows which packets actually have a file in them.
