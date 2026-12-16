# Snapped Phish-ing Line | TryHackMe Writeup

- **Author:** [n1cebot](https://github.com/n1cebot)
- **Platform:** TryHackMe
- **Difficulty:** Easy
- **OS:** Linux
- **Room:** [Snapped Phish-ing Line](https://tryhackme.com/room/snappedphishingline)
- **Category:** Phishing Analysis
- **Tools:** VirusTotal, CyberChef

## Scenario

> As a member of the IT department at SwiftSpend Financial, you are responsible for assisting employees with technical concerns. What initially appeared to be a routine day quickly escalated when multiple employees across different departments reported receiving a suspicious email. Several users noted unusual characteristics in the message, and unfortunately, some had already submitted their credentials and were no longer able to access their accounts. With the potential for a wider compromise, the incident has been escalated for investigation. Your task is to analyze the available evidence, determine the scope of the attack, and uncover how the adversary operated.

In this room I had to go through a few phishing emails, follow the link from the attachment to the attacker's server and see what the attacker left there.

## Questions

- **Q1.** Begin reviewing the emails in the `phish-emails` folder on your desktop. Which individual received the email regarding a Quote for Services Rendered?
- **Q2.** What email address was used by the adversary to send the phishing emails?
- **Q3.** Investigate the attachment in the email addressed to Zoe Duncan. What is the root domain of the redirection URL found within the file?
- **Q4.** Open the attachment in your VM web browser. Which company is the login page impersonating?
- **Q5.** Let's check if the attacker left any files exposed on the same website. Navigate to the `/data` directory. What is the name of the archive file?
- **Q6.** Download the phishing kit archive to your virtual environment. Using the `sha256sum` command, what is the `SHA256` hash of the file?
- **Q7.** Investigate the file hash from the previous question using VirusTotal. Aside from phishing, what other threat category is assigned to the `ZIP` archive?
- **Q8.** Review the VirusTotal Details page for the phishing kit. How many files are contained within the archive?
- **Q9.** Let's see if the attacker has exposed any captured credentials. Navigate to the `/data/Update365/` directory and investigate the log file. What is the email address of the user who submitted their credentials more than once?
- **Q10.** Extract the phishing kit archive and locate the `submit.php` file. What email address is used by the adversary to collect compromised credentials?
- **Q11.** Return to the phishing URL and locate the `flag.txt` file. Using CyberChef to decode the flag, what is the secret value?

## Evidence

The room gives a `phish-emails` folder on the desktop with five `.eml` files: one "Quote for Services Rendered" email and four "Group Marketing Online Direct Credit Advice" emails. Each Direct Credit Advice file has the recipient's address at the end of its name.

![phish-emails folder with five .eml files](images/phish-emails-folder.png)

## Email Analysis

Q1 was about the Quote for Services Rendered email, so I started with `Quote for Services Rendered processed on June 29 2020 100132 AM.eml` and opened it in Thunderbird. The headers answered the first question right away. The email went to `[REDACTED]` (Q1).

There isn't much in the email itself. It has one line about an attached quote, a signature with a "Group Marketing Online" logo, and a red banner from the mail system saying it came from an external sender.

![Quote email opened in Thunderbird](images/quote-email-thunderbird.png)

Then I opened the other four emails to see who else got hit. They're all the same Direct Credit Advice email, each sent to a different SwiftSpend employee (one of them is Zoe Duncan). Only the To field and the address in the subject are different. The body says a Direct Credit Advice is attached and that no paper copy will be sent by post. The signature is the same as in the quote email.

All five emails have the same sender, "Group Marketing Online Accounts Payable" `[REDACTED]` (Q2), and Thunderbird shows the same date and time for every one of them: 6/29/20, 06:01.

## HTML Attachment

Next I went back to the email to Zoe Duncan (`Group Marketing Online Direct Credit Advice - zoe.duncan@swiftspend.finance.eml`). Its attachment is called `Direct Credit Advice.html`. I saved it to the `phish-emails` folder and opened it in the Ubuntu text editor to read the source.

![Source of the HTML attachment in a text editor](images/html-attachment-source.png)

Turns out the whole file is just a redirect. The `<meta http-equiv="refresh" content="0;URL=...">` tag sends the browser to another page after 0 seconds, and there's also a "click here" link to the same place in case the redirect doesn't work. The URL points to `/data/Update365/office365/40e7baa2f826a57fcf04e5202526f8bd/` on an external server, and Zoe's address is passed in the `email` parameter. The root domain of that URL is `[REDACTED]` (Q3).

## Fake Login Page

Then I opened the same attachment in Firefox. It redirected me right away to `enterpassword.php` on that server. Zoe's email address was already filled in and the page only asked for the password, so that's what the `email` parameter was for. The site runs over plain HTTP. The logo, the favicon and the layout copy the sign-in page of `[REDACTED]` (Q4).

![Fake login page with the victim's email already filled in](images/fake-login-page.png)

## Exposed Files on the Phishing Server

Q5 pointed to the `/data` directory, so I went to `http://[REDACTED]/data/`. Directory listing was turned on (the footer says Apache/2.4.56 on Debian), so I could see everything in the folder. There was an `Update365/` directory and a 394K archive called `[REDACTED]` (Q5). This was the phishing kit the attacker had uploaded.

![Directory listing of /data](images/data-directory-listing.png)

I downloaded the archive to `~/Downloads` and calculated its SHA256 hash, so I could look it up on VirusTotal without uploading the file:

```bash
damianhall@ip-10-114-162-120:~/Downloads$ sha256sum [REDACTED]
[REDACTED]  [REDACTED]
```

The hash is `[REDACTED]` (Q6).

## VirusTotal

When I searched for the hash, 32 of 65 vendors had flagged the archive as malicious. On the Detection tab, Threat categories had three labels: phishing, hacktool and `[REDACTED]` (Q7). The room accepted `[REDACTED]` (Q7), so I guess hacktool was added on VirusTotal after the room was made.

![VirusTotal Detection tab for the archive](images/virustotal-detection.png)

On the Details tab, the Bundle Info section says the archive has `[REDACTED]` (Q8) contained files and 520.27 KB uncompressed. The files inside were last modified between 2019-10-06 and 2020-04-07, so the kit was ready a couple of months before the emails went out.

![VirusTotal Bundle Info](images/virustotal-bundle-info.png)

## Captured Credentials

Then I checked `/data/Update365/`. Directory listing worked here too. Inside there was a `log.txt` file (2.5K) and an `office365/` folder.

![Directory listing of /data/Update365](images/update365-directory-listing.png)

`log.txt` is where the kit saves what the victims typed in. Each entry has the email, the password, the client IP, the user agent, the country and the date, plus a geoiptool link and a "Created BY Real Carder" line at the end.

![Captured credentials in log.txt](images/captured-credentials-log.png)

The first entry looks different from the rest. It's a Gmail address from 158.62.17.197 (Philippines) with a Firefox on Linux user agent, logged at 10:00 am. All the other entries come from the same IP, 64.62.197.80 (United States), with the same Chrome on Windows user agent, all at 10:01 am on Mon Jun 29, 2020.

There are four different SwiftSpend addresses in those entries, and they're the same four people who got the Direct Credit Advice emails. The person who got the quote email isn't in the log. One of the four addresses shows up twice, with the same password both times: `[REDACTED]` (Q9). So four out of the five employees who got the phishing emails gave their passwords to the attacker.

## Phishing Kit

To get to `submit.php`, I extracted the archive first:

```bash
damianhall@ip-10-114-162-120:~/Downloads$ unzip [REDACTED]
Archive:  [REDACTED]
   creating: Update365/office365/
  inflating: Update365/office365/.DS_Store
  inflating: Update365/office365/blocker.php
  inflating: Update365/office365/delete.php
  inflating: Update365/office365/error_log
  inflating: Update365/office365/index.php
  inflating: Update365/office365/robots.txt
[snip]
   creating: Update365/office365/Validation/
  inflating: Update365/office365/Validation/ay5mw92o3or77qgeyn118kxl.php
  inflating: Update365/office365/Validation/enterpassword.php
  inflating: Update365/office365/Validation/enterpasswordagain.php
[snip]
  inflating: Update365/office365/Validation/redirecttoinbox.php
  inflating: Update365/office365/Validation/resubmit.php
  inflating: Update365/office365/Validation/retry.php
[snip]
  inflating: Update365/office365/Validation/submit.php
  inflating: Update365/office365/Validation/updat.cmd
  inflating: Update365/office365/Validation/update
damianhall@ip-10-114-162-120:~/Downloads$ ls
Update365  [REDACTED]
```

The login pages are in `office365/Validation/`, including `enterpassword.php`, the same page I saw in the browser. I used `find` to get the exact path of `submit.php` and then printed it:

```bash
damianhall@ip-10-114-162-120:~/Downloads$ find Update365/ -type f -name submit.php
Update365/office365/Validation/submit.php
damianhall@ip-10-114-162-120:~/Downloads$ cat Update365/office365/Validation/submit.php
<?php

if ($_SERVER['REQUEST_METHOD'] == 'GET')
{
print '
<html><head>
<title>403 - Forbidden</title>
</head><body>
<h1>403 Forbidden</h1>
<p></p>
<hr>
</body></html>
';
exit;
}
[snip]
$country = visitor_country();
$browser = $_SERVER['HTTP_USER_AGENT'];
$adddate = date("D M d, Y g:i a");
$from = $_SERVER['SERVER_NAME'];
$ip = getenv("REMOTE_ADDR");
$hostname = gethostbyaddr($ip);
$email = $_POST['email'];
$password = $_POST['password'];
$passchk = strlen($password);


$message .= "---------+ Office365 Login  |+-------\n";
$message .= "Email : ".$email."\n";
$message .= "Password : ".$password."\n";
$message .= "-----------------------------------\n";
$message .= "Client IP: ".$ip."\n";
$message .= "User Agent : ".$browser."\n";
$message .= "Country : ".$country."\n";
$message .= "Date: ".$adddate."\n";
$message .= "--- http://www.geoiptool.com/?IP=$ip ----\n";
$message .= "--+ Created BY Real Carder +---\n";


$send = "[REDACTED]";
```

The first block is a nice trick. If someone opens `submit.php` with a GET request (for example just by visiting it in a browser), the script shows a fake "403 Forbidden" page and stops. Only the POST from the login form gets past it. The part I cut out builds a random URL and redirects the victim to it with `header('location:...')`.

After that, the script takes the email and password from the form, adds the IP, user agent, country and date, and puts it all into `$message`. It's the same format as the entries in `log.txt`, even the "Created BY Real Carder" line. At the end, `$send` is set to an external address, `[REDACTED]` (Q10). That's the address the kit uses to collect the stolen credentials.

## Flag

The last task was to find `flag.txt` on the phishing site. It took me a few tries in different directories before I found it at `http://[REDACTED]/data/Update365/office365/flag.txt`.

![flag.txt opened in the browser](images/flag-txt-in-browser.png)

The file says "The secret is:" followed by a string that looked like Base64 (only letters and digits, with `=` at the end). I decoded it in CyberChef with From Base64 and right away noticed that the output ended with `{MHT`, which is "THM{" backwards. So the flag was just reversed.

![CyberChef with From Base64 only](images/cyberchef-from-base64.png)

I added Reverse (By Character) after From Base64 and got the flag: `[REDACTED]` (Q11).

![CyberChef with From Base64 and Reverse](images/cyberchef-base64-reverse.png)

## Timeline

Thunderbird shows 06:01 for the emails, but the quote email's subject says 10:01:32 AM. The 4-hour gap is probably just the VM's time zone, so I used 10:01 to match the times in `log.txt`.

- **2019-10-06 to 2020-04-07** - files inside the phishing kit were last modified (VirusTotal Bundle Info).
- **2020-06-29 10:00** - first entry in `log.txt`, a Gmail address from an IP in the Philippines.
- **2020-06-29 10:01** - five phishing emails from the same "Group Marketing Online" address reach SwiftSpend: one quote email and four Direct Credit Advice emails with an HTML attachment.
- **2020-06-29 10:01** - credentials of all four Direct Credit Advice recipients end up in `log.txt` from 64.62.197.80, one account twice.

## Lessons learned

- An HTML attachment can be dangerous even without any JavaScript. A single `<meta refresh>` tag is enough to send someone to a phishing page, so it's worth opening the file in a text editor first and checking where it points.
- A "403 Forbidden" page doesn't always mean a script is blocked. A phishing script can fake that error for GET requests and still work for POST from the login form, so it's better to check the code than to trust the error page.
