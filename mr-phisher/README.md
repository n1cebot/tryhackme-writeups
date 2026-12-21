# Mr. Phisher | TryHackMe Writeup

- **Author:** [n1cebot](https://github.com/n1cebot)
- **Platform:** TryHackMe
- **Difficulty:** Easy
- **OS:** Linux
- **Room:** [Mr. Phisher](https://tryhackme.com/room/mrphisher)
- **Category:** Phishing Analysis
- **Tools:** LibreOffice Writer, Python

## Scenario

> I received a suspicious email with a very weird looking attachment. It keeps on asking me to "enable macros". What are those?

The room is about a phishing attachment with a macro inside. I wanted to see what the macro does without letting it run.

## Goal

Find the flag hidden in the email attachment.

## The attachment

The files for the room were in `~/mrphisher` on the VM, so I listed the folder first:

```bash
ubuntu@thm-mr-phisher:~/mrphisher$ ls -la
total 132
drwxrwxr-x  2 ubuntu ubuntu  4096 Jun  8  2022 .
drwxr-xr-x 17 ubuntu ubuntu  4096 Sep 30 20:57 ..
-rwxrwxrwx  1 ubuntu ubuntu 63346 Jan 29  2022 MrPhisher.docm
-rw-rw-r--  1 ubuntu ubuntu 58947 Mar 11  2022 mr-phisher.zip
```

There's the attachment, `MrPhisher.docm`, and a `mr-phisher.zip` archive, which only had the same `.docm` inside, so I worked on `MrPhisher.docm` directly.

`.docm` is the macro-enabled Word format, so the file can carry VBA macros. That's what the "enable macros" prompt from the scenario is about: the document wants you to let its code run.

## Opening the document safely

Next, I opened `MrPhisher.docm` in LibreOffice Writer with macro execution disabled, so nothing inside could run when the file opened. LibreOffice confirmed that the document has macros and that it didn't run them:

![LibreOffice warning that the document contains macros and their execution is disabled](images/libreoffice-macro-security-warning.png)

The document opens with a meme picture and nothing else useful, so I moved on to the macros, since that's what the scenario points at.

![MrPhisher.docm opened in LibreOffice Writer](images/docm-opened-in-libreoffice.png)

## Finding the macro

To check the macros, I went to `Tools` -> `Macros` -> `Organize Macros` -> `Basic...`. `ThisDocument` was empty, and the only macro was `Format` in a module called `NewMacros`. It's not named `AutoOpen` or `Document_Open`, so it doesn't run on its own when the file opens.

![LibreOffice Basic Macros dialog with the NewMacros module and the Format macro](images/libreoffice-basic-macros-newmacros.png)

## What the macro does

I opened `Format` in the Basic editor to take a closer look:

```vba
Rem Attribute VBA_ModuleType=VBAModule
Option VBASupport 1
Sub Format()
Dim a()
Dim b As String
a = Array([REDACTED])
For i = 0 To UBound(a)
b = b & Chr(a(i) Xor i)
Next
End Sub
```

The macro wasn't dangerous at all. It takes a hardcoded list of numbers (redacted here, because decoding it gives the flag straight away), XORs each number with its position in the list (`i`), turns the result into a character with `Chr` and adds it to the string `b`. That's it, there's no download or shell command anywhere in the code.

## Decoding the flag

Since I'm more familiar with Python, I rewrote the same logic as a short script, `flag.py`:

```python
a = [REDACTED]
b = ''
for i, val in enumerate(a):
        b+= chr(val ^ i)
print(b)
```

`enumerate()` gives both the index and the value, and `^` is XOR in Python, so `chr(val ^ i)` does the same thing as `Chr(a(i) Xor i)` in the macro.

Running the script printed the flag:

```bash
ubuntu@thm-mr-phisher:~$ python3 flag.py
[REDACTED]
```

So the flag was `[REDACTED]`. The "weird looking attachment" turned out to be harmless. The only thing hidden in it was the flag, encoded as a list of numbers in the macro.
