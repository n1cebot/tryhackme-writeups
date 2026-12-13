# Investigating Windows | TryHackMe Writeup

- **Author:** [n1cebot](https://github.com/n1cebot)
- **Platform:** TryHackMe
- **Difficulty:** Easy
- **OS:** Windows
- **Room:** [Investigating Windows](https://tryhackme.com/room/investigatingwindows)
- **Category:** Endpoint Forensics, Log Analysis
- **Tools:** PowerShell, Event Viewer, Task Scheduler

## Scenario

> A windows machine has been hacked, its your job to go investigate this windows machine and find clues to what the hacker might have done.

I picked this room to practice investigating a hacked Windows machine with what's already on the system, mostly Event Viewer, Task Scheduler and PowerShell.

## Questions

- **Q1.** Whats the version and year of the windows machine?
- **Q2.** Which user logged in last?
- **Q3.** When did John log onto the system last?
- **Q4.** What IP does the system connect to when it first starts?
- **Q5.** What two accounts had administrative privileges (other than the Administrator user)?
- **Q6.** Whats the name of the scheduled task that is malicous.
- **Q7.** What file was the task trying to run daily?
- **Q8.** What port did this file listen locally for?
- **Q9.** When did Jenny last logon?
- **Q10.** At what date did the compromise take place?
- **Q11.** During the compromise, at what time did Windows first assign special privileges to a new logon?
- **Q12.** What tool was used to get Windows passwords?
- **Q13.** What was the attackers external control and command servers IP?
- **Q14.** What was the extension name of the shell uploaded via the servers website?
- **Q15.** What was the last port the attacker opened?
- **Q16.** Check for DNS poisoning, what site was targeted?

## System Info

First I wanted to know what system I was working on, so I pressed `Win + R` and ran `winver`.

![About Windows window opened with winver](images/winver-about-windows.png)

The machine was running `[REDACTED]` (Q1).

## Logons and Accounts

### Last logon

To find out who logged in last, I filtered the Security log in Event Viewer for Event ID 4624 (successful logon) and sorted the events by date.

![Security log filtered for Event ID 4624](images/event-viewer-4624-logons.png)

The newest event was a logon of `[REDACTED]` (Q2). These events are from my own session on the machine, not from the attack, but the room accepted this answer.

### John

For John I didn't need the logs. `net user <name>` shows a `Last logon` field for local accounts, so I listed the local users and then checked John:

```powershell
PS C:\Users\Administrator> Get-LocalUser

Name           Enabled Description
----           ------- -----------
Administrator  True    Built-in account for administering the computer/domain
DefaultAccount False   A user account managed by the system.
Guest          True    Built-in account for guest access to the computer/domain
Jenny          True
John           True
ssm-user       True


PS C:\Users\Administrator> net user John
User name                    John
Full Name                    John
Comment
User's comment
Country/region code          000 (System Default)
Account active               Yes
Account expires              Never

Password last set            [REDACTED] 5:48:19 PM
Password expires             Never
Password changeable          [REDACTED] 5:48:19 PM
Password required            Yes
User may change password     Yes

Workstations allowed         All
Logon script
User profile
Home directory
Last logon                   [REDACTED]

Logon hours allowed          All

Local Group Memberships      *Users
Global Group memberships     *None
The command completed successfully.
```

John's last logon was `[REDACTED]` (Q3).

### Administrators group

To see who else had admin rights, I used `Get-LocalGroupMember`, which lists all members of a local group:

```powershell
PS C:\Users\Administrator> Get-LocalGroupMember -Group "Administrators"

ObjectClass Name                          PrincipalSource
----------- ----                          ---------------
User        EC2AMAZ-I8UHO76\Administrator Local
User        EC2AMAZ-I8UHO76\[REDACTED]    Local
User        EC2AMAZ-I8UHO76\[REDACTED]    Local
User        EC2AMAZ-I8UHO76\ssm-user      Local
```

Besides Administrator there were three accounts. I left out `ssm-user`. From what I read online, it's a local account that the AWS Systems Manager (SSM) Agent creates automatically on managed instances, so it belongs to the platform and not to the attacker. That left `[REDACTED]` (Q5).

### Jenny

Same as with John, I used `net user` to check Jenny's last logon:

```powershell
PS C:\Users\Administrator> net user Jenny
User name                    Jenny
Full Name                    Jenny
Comment
User's comment
Country/region code          000 (System Default)
Account active               Yes
Account expires              Never

Password last set            [REDACTED] 4:52:25 PM
Password expires             Never
Password changeable          [REDACTED] 4:52:25 PM
Password required            Yes
User may change password     Yes

Workstations allowed         All
Logon script
User profile
Home directory
Last logon                   [REDACTED]

Logon hours allowed          All

Local Group Memberships      [REDACTED]      *Users
Global Group memberships     *None
The command completed successfully.
```

Jenny's `Last logon` was `[REDACTED]` (Q9).

## Persistence

### Run key

The question was about a connection the system makes when it starts, so I started by checking the `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` key, where programs that start automatically are registered:

```powershell
PS C:\Users\Administrator> Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"

UpdateSvc    : C:\TMP\p.exe -s \\[REDACTED] 'net user' > C:\TMP\o2.txt
BadrClient   : wscript.exe "C:\badr\start-badr.vbs" //B //NoLogo
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion
PSChildName  : Run
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

The `UpdateSvc` entry stood out right away. It runs `p.exe` from `C:\TMP` with a remote host as the target and `net user` as the command, then saves the output to `C:\TMP\o2.txt`. The syntax looked like PsExec, so I checked the file's properties:

![Details tab of p.exe properties](images/p-exe-file-details.png)

Turns out it's Sysinternals PsExec 1.98 (original filename `psexec.c`), just renamed to `p.exe`. So at logon the machine connects to `[REDACTED]` (Q4) and runs `net user` there as SYSTEM (that's what `-s` does).

### Scheduled task

Next I opened Task Scheduler and checked the root folder (`\`), since most of the other tasks were in `Microsoft\Windows`.

![Root folder in Task Scheduler with the malicious task selected](images/task-scheduler-root-tasks.png)

Three tasks there looked odd, so I checked the Actions tab of each one. `check logged in` runs every day at 4:59 PM and only starts Internet Explorer:

```
"C:\Program Files (x86)\Internet Explorer\iexplore.exe"
```

`falshupdate22` has a one-time trigger at 4:49 PM that repeats every 2 minutes. It starts a hidden PowerShell window (`-nop` skips loading the profile), but the command after `-c` is empty, so at least on this machine it doesn't do anything:

```
powershell.exe -WindowStyle Hidden -nop -c ""
```

The third one runs a PowerShell script from `C:\TMP`, the same folder where the Run key had `p.exe`. That made it the malicious task: `[REDACTED]` (Q6). Its trigger says it runs every day at 4:55 PM, and the Details column in the Actions tab shows what it starts:

```
C:\TMP\[REDACTED] -l [REDACTED]
```

So the file the task tried to run daily was `[REDACTED]` (Q7). The `-l` argument means listen mode, and the number after it is the local port the script listens on: `[REDACTED]` (Q8).

## Dating the Compromise

To find the date, I started by checking when the malicious task and the script were created. Task Scheduler stores every task as a file in `C:\Windows\System32\Tasks`, so the file's `CreationTime` shows when the task was created:

```powershell
PS C:\Users\Administrator> Get-Item "C:\Windows\System32\Tasks\[REDACTED]" | Select-Object Name, CreationTime, LastWriteTime

Name              CreationTime           LastWriteTime
----              ------------           -------------
[REDACTED]        [REDACTED] 4:56:16 PM  [REDACTED] 4:58:30 PM
```

```powershell
PS C:\Users\Administrator> Get-Item "C:\TMP\[REDACTED]" | Select-Object Name, CreationTime, LastWriteTime

Name        CreationTime           LastWriteTime
----        ------------           -------------
[REDACTED]  [REDACTED] 4:45:03 PM  [REDACTED] 4:37:37 PM
```

Both were created on the same day. To be sure, I also checked when the two extra accounts were added to the Administrators group. I filtered the Security log for Event ID 4732, which is logged when a member is added to a security-enabled local group:

![Event 4732 for the first account added to Administrators](images/event-viewer-4732-admin-group-add-1.png)

![Event 4732 for the second account added to Administrators](images/event-viewer-4732-admin-group-add-2.png)

Both accounts were added by Administrator, about 13 minutes apart. Finally, I checked the creation times of the other files in `C:\TMP`:

```powershell
PS C:\Users\Administrator> Get-ChildItem "C:\TMP" | Select-Object Name, CreationTime, LastWriteTime

Name                  CreationTime           LastWriteTime
----                  ------------           -------------
d.txt                 [REDACTED] 4:44:51 PM  [REDACTED] 4:37:37 PM
mim-out.txt           [REDACTED] 4:45:27 PM  [REDACTED] 4:37:37 PM
mim.exe               [REDACTED] 4:45:19 PM  [REDACTED] 4:37:37 PM
moutput.tmp           [REDACTED] 4:39:33 PM  [REDACTED] 4:45:31 PM
nbtscan.exe           [REDACTED] 4:46:03 PM  [REDACTED] 4:37:37 PM
[REDACTED]            [REDACTED] 4:45:03 PM  [REDACTED] 4:37:37 PM
p.exe                 [REDACTED] 4:46:37 PM  [REDACTED] 4:37:37 PM
scan1.tmp             [REDACTED] 4:40:08 PM  [REDACTED] 4:46:03 PM
scan2.tmp             [REDACTED] 4:40:08 PM  [REDACTED] 4:46:09 PM
scan3.tmp             [REDACTED] 4:40:08 PM  [REDACTED] 4:46:15 PM
schtasks-backdoor.ps1 [REDACTED] 4:47:04 PM  [REDACTED] 4:37:37 PM
somethingwindows.dmp  [REDACTED] 4:45:13 PM  [REDACTED] 4:45:14 PM
sys.txt               [REDACTED] 4:40:13 PM  [REDACTED] 4:46:32 PM
WMIBackdoor.ps1       [REDACTED] 4:45:08 PM  [REDACTED] 4:37:37 PM
xCmd.exe              [REDACTED] 4:46:51 PM  [REDACTED] 4:37:37 PM
```

Everything pointed to the same day, so the compromise took place on `[REDACTED]` (Q10).

## Special Privileges (Event ID 4672)

I filtered the Security log for Event ID 4672 (special privileges assigned to a new logon) and set the date range to the day of the compromise. That still left 64 events. I tried the first few, but none of them worked.

After a while, the only thing that helped was the hint:

![Room hint for the special privileges question](images/room-hint-special-logon.png)

The hint only gives the seconds, so I looked for an event that ended in :49 and found it:

![Event 4672 that the room accepted](images/event-viewer-4672-special-logon.png)

The answer was `[REDACTED]` (Q11). The selected event is a SYSTEM logon (Logon ID `0x3E7`), and I'm still not sure how I could get this answer without the hint, since there are other 4672 events right before it.

## Credential Access

I went back to `C:\TMP`, since that's where the malicious script was. One file caught my attention: `mim-out.txt`. The name made me think of a well-known credential dumping tool.

![Two files in C:\TMP](images/tmp-folder-credential-dump-files.png)

Opening the file confirmed it. It's the output of `sekurlsa::logonpasswords`, with NTLM and SHA1 hashes and even a plaintext password from `wdigest`. The tool used to get Windows passwords was `[REDACTED]` (Q12).

![mim-out.txt opened in Notepad](images/credential-dump-output.png)

## C2 and the hosts File

I thought for a while about where to look for the C2 IP, and then I remembered the Windows `hosts` file. Windows checks it before asking DNS, so it's an easy way to redirect traffic.

```powershell
PS C:\Users\Administrator> Get-Content "C:\Windows\System32\drivers\etc\hosts"
# Copyright (c) 1993-2009 Microsoft Corp.
[snip]
# localhost name resolution is handled within DNS itself.
#       127.0.0.1       localhost
#       ::1             localhost
10.2.2.2        update.microsoft.com
127.0.0.1  www.virustotal.com
127.0.0.1  www.www.com
127.0.0.1  dci.sophosupd.com
10.2.2.2        update.microsoft.com
127.0.0.1  www.virustotal.com
127.0.0.1  www.www.com
127.0.0.1  dci.sophosupd.com
10.2.2.2        update.microsoft.com
127.0.0.1  www.virustotal.com
127.0.0.1  www.www.com
127.0.0.1  dci.sophosupd.com
[REDACTED] [REDACTED]
[REDACTED] www.[REDACTED]
```

The file had classic evasion entries. `www.virustotal.com` and the Sophos update server `dci.sophosupd.com` point to `127.0.0.1`, probably to stop security tools from reaching them, and `update.microsoft.com` points to the private IP `10.2.2.2`, probably to break OS updates.

At the bottom, a domain and its `www` version were mapped to an external IP. It looked suspicious right away, but I still checked the IP's historical WHOIS records on VirusTotal:

![Historical WHOIS of the IP on VirusTotal](images/virustotal-ip-historical-whois.png)

The records show Charter Communications Inc as the owner, not the company behind the domain. At that point I was sure this was the attacker's C2 server, `[REDACTED]` (Q13), and that the hosts entry was there to make C2 connections look like normal web browsing.

The same two lines answered the DNS poisoning question: the targeted site was `[REDACTED]` (Q16).

## Web Shell

Earlier I had noticed an `inetpub` folder in `C:\`. It's the default root folder of IIS (Microsoft's web server), so I checked it and found three files in `wwwroot`:

![Files in C:\inetpub\wwwroot](images/inetpub-wwwroot-files.png)

I opened all three. `b.[REDACTED]` is a ready-made web file browser (version 1.2 according to its header), which lets you copy, move, delete and edit files on the server and download them:

![Beginning of the file browser source in Notepad](images/web-file-browser-source.png)

`shell.gif` opened in Paint as a small, mostly black picture, so the image itself didn't show anything suspicious:

![shell.gif opened in Paint](images/shell-gif-in-paint.png)

Because of the name, I also opened it in Notepad:

![shell.gif opened in Notepad](images/shell-gif-in-notepad.png)

It starts with a normal GIF header (`GIF89a`), and after the image data there's the HTML of an ASP.NET page (`show.aspx`) with a form and a `__VIEWSTATE` field. It's only plain HTML, with no server-side code, so despite the name it doesn't look like a working shell.

The typical command execution web shell was `tests.[REDACTED]`:

![Web shell source opened in Notepad](images/web-shell-source.png)

The page shows a form with a `cmd` field, passes its value to `Runtime.getRuntime().exec()` and prints the output back on the page. So the uploaded shell had the `[REDACTED]` (Q14) extension.

## Firewall

For the last port the attacker opened, I went to Windows Firewall with Advanced Security. Most of the default inbound rules belong to predefined groups, so I filtered the inbound rules to show only the ones without a group:

![Inbound rules without a group](images/firewall-inbound-rules-no-group.png)

Only two rules were left: `Allow outside connections for development` and `Service Firewall`. The console doesn't show when a rule was created, so I went to the firewall log in Event Viewer (Applications and Services Logs > Microsoft > Windows > Windows Firewall With Advanced Security > Firewall) and filtered it for Event ID 2004, which is logged when a rule is added.

![Event 2004 for the Service Firewall rule](images/firewall-event-2004-service-firewall.png)

`Service Firewall` was added less than a minute after the development rule, so it looked like the answer was its port, 8888. The log also had some later 2004 events, starting in 2021, so I checked those as well:

![Event 2004 for a rule added by Windows Defender](images/firewall-event-2004-defender-rule.png)

They were all Windows Defender's own rules (added by `SYSTEM`, with `MsMpEng.exe` as the modifying application), so nothing from the attacker. `Service Firewall` was still the newest rule that wasn't from Defender, but the room didn't accept 8888. I think it's a mistake in the room. So I went one step back and checked the development rule, the upper one of the two I found earlier:

![Event 2004 for the development rule](images/firewall-event-2004-development-rule.png)

Its local port, `[REDACTED]` (Q15), was accepted.

## Timeline

All times are from the day of the compromise (Q10), as shown on the machine.

- 4:37 PM - LastWriteTime of most files in `C:\TMP` and of the files in `inetpub\wwwroot`
- 4:39 PM - first extra account added to Administrators (Event ID 4732), `moutput.tmp` created in `C:\TMP`
- 4:40 PM - `scan1.tmp` to `scan3.tmp` and `sys.txt` created in `C:\TMP`
- 4:44-4:47 PM - tools and scripts created in `C:\TMP`: the listener script, `mim.exe` and `mim-out.txt`, `WMIBackdoor.ps1`, `nbtscan.exe`, `p.exe` (renamed PsExec), `xCmd.exe`, `schtasks-backdoor.ps1`
- 4:52 PM - second extra account added to Administrators (Event ID 4732)
- 4:56 PM - malicious scheduled task created (file in `C:\Windows\System32\Tasks`)
- 5:20-5:21 PM - two inbound firewall rules added (Event ID 2004)

## Lessons Learned

- Timestamps can show that a file was copied onto the machine. Most tools in `C:\TMP` had a LastWriteTime (4:37:37 PM) older than their CreationTime (4:44-4:47 PM), because Windows keeps the modification time when copying a file but gives it a new creation time.
- A renamed tool still shows its real name in Properties > Details. `p.exe` turned out to be Sysinternals PsExec, with `psexec.c` as the original filename.
