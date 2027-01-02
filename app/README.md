# 0xCipherLink desktop app

Encrypted file and folder transfer between two computers on a network.

## Setup

Windows: double-click **`start.bat`**. It installs what is missing and opens the app.

Or by hand:

    pip install -r requirements.txt
    python app.py

To make a single `.exe` that runs without Python, double-click `build_exe.bat`
on a Windows computer. The result is in the `dist` folder.

Python 3.10 or newer. `tkinter` comes with the normal Windows installer of Python.

## Checking downloads

`requirements.txt` lists every library at a fixed version with its checksum, and pip refuses
a download that does not match. `build_exe.bat` also writes the checksum of the `.exe` to
`dist\0xCipherLink.exe.sha256.txt`. Publish it with the program. A person who downloads it runs

    certutil -hashfile 0xCipherLink.exe SHA256

and compares. This shows the file is the one you published; it does not show who published it.

## Use

The window opens on the **Dashboard**, with a sidebar for Send, Receive, Phone / Browser,
History and Security. `python app_classic.py` opens the earlier, plainer window (it has no
Security page).

- **Dashboard:** totals that lift and glow under the mouse, a live speed graph, receiver and
  phone-sharing status, and the data moved in the last 7 days.
- **Run demo:** sends a 200 MB test file to this computer through the real encryption, checks
  the copy with SHA-256 and deletes both. Handy for showing the project with one computer.
- **+ Text:** on the Send page, sends a message, link or code. The receiver gets a window with
  a Copy button (it is also saved as a text file).
- **Export CSV:** on the History page.
- **Switches:** dark or light mode, and animations on or off (turn them off on a slow PC).

1. **Receiver:** open the Receive page, click Generate (or type a password), click Start receiving.
2. **Sender:** open the Send page, add files or folders, click Find (or type the
   receiver's IP), enter the same password, click Send.
3. The receiver sees the file list and accepts or declines.

Files are saved to `Downloads/0xCipherLink` unless you pick another folder.
On Windows, allow Python through the firewall on **private** networks when asked.

## App password

The first time the app opens it offers to set a password. After that it is asked on every
start. Turn it on or off on the Security page (to change it, turn it off and on again).

It keeps somebody who sits down at your computer out of the app. It does not stop somebody
who can use your Windows account freely, and it does not cover `cli.py` or `app_classic.py`.
Lock Windows (Win+L) when you leave. Forgot it? Delete `app_lock.json` in the `.0xcipherlink`
folder in your user folder.

## Send by link (uses your website)

First put your own website online (see `../website/SETUP.txt`).
Open the app, choose **Send by link**, type your website address and upload code, add files and press
**Create link**. Send the link to your friend. They open it in a browser; they do not need
this app. To open a link somebody sent you, paste it under **Open a link**.

- The app and the website use the same format, so links work both ways.
- Files are locked on your computer before they leave it. The limit is 100 MB.
- The upload code is not saved. Type it again after restarting the app.

## Phones and other computers (nothing to install)

1. Open the **Phone / Browser** page and click **Start sharing**.
2. Connect the phone to the same Wi-Fi and scan the QR code.
3. The browser warns that the certificate is not trusted. This is expected for a
   certificate made by your own computer. Choose Advanced, then continue.
4. Send files from the phone, or download files you added on the computer.

An interrupted upload continues where it stopped: choose the same file again.

Command line:

    python cli.py receive --dir received
    python cli.py send 192.168.1.5 report.pdf photos
    python cli.py discover
    python cli.py web --share report.pdf
    python cli.py receive --lock
    python cli.py unlock photo.jpg.locked
    python cli.py code

**Both computers need this same version.** It cannot talk to earlier versions.

## Security features

- **Quantum computers:** the direct transfer adds ML-KEM-768 to X25519, so a transfer that
  somebody records today should stay private even if quantum computers break X25519. Each
  computer also signs with ML-DSA-65 as well as Ed25519, and both signatures must check out.
  The password exchange (SPAKE2) is not quantum-safe.
- **Files from outside (Windows):** received, downloaded and unlocked files are marked as the
  browser marks downloads. Windows warns before running a program, and Office opens documents
  in Protected View. To trust one file: right-click, Properties, Unblock.
- **Private keys (Windows):** this computer's keys are sealed to your Windows account
  (`.dpapi` files). A copy of them does not work on another computer or account.
- **File sizes in links:** an upload is stretched by a few percent, so the website sees
  only roughly how big it is. This needs the updated website.
- **Password guessing:** the password is used in SPAKE2, a password-authenticated key
  exchange. A recording, or a fake receiver, cannot be used to test guesses later; a pretender
  gets one guess per connection. Five wrong passwords block that address for 5 minutes.
- **Which device:** each computer has its own Ed25519 and ML-DSA-65 keys, shown as one code
  such as `AB12-CD34-EF56`. The code changed once when ML-DSA was added; devices you had
  already met are still recognised the next time. The accept window shows the sender's code and whether you know it.
  Compare the code by voice or in person the first time.
- **Signed receipts:** the sender signs the hash of every file. Check a receipt on the
  Security page to see the signature and whether the saved files have changed since.
- **Locked files (optional):** received files and phone uploads are encrypted while they are
  written, and saved as `.locked`. Open them with *Unlock a file*. A forgotten lock password
  cannot be recovered.
- **Private mode:** switch off *Keep history and receipts*.
- **Program warning:** the accept window warns about `.exe`, `.bat`, `.js` and similar files.
- **Phone uploads** wait for your Accept (switch it off on the Security page).

## Features

- AES-256-GCM with PBKDF2-HMAC-SHA256 (600,000 iterations), X25519 and ML-KEM-768 key exchange, Ed25519 and ML-DSA-65 signatures
- Tampered, reordered or cut-off data is rejected; a failed transfer adds no files
- An interrupted transfer continues where it stopped when you send the same files again
- Text-like files are compressed while sending; photos, videos and zip files are sent as they are
- Multiple files and folders, streamed in 256 KB pieces (large files do not fill memory)
- Progress, speed, time left, cancel on both sides
- Accept or decline before anything is received; existing files are never overwritten
- One transfer at a time; a silent or wrong connection does not hold up a real sender
- Receiver discovery on the local network, transfer history, password generator

## What is still not protected

- Anyone who **knows the password** can send to you. Read the device code before accepting.
- A device code identifies a computer, not a person. Someone using your computer, or a harmful
  program running as you, can send as you. Outside Windows, so can anyone with a copy of
  `~/.0xcipherlink`.
- ML-KEM and ML-DSA cover the key exchange and device signatures of direct transfers. SPAKE2,
  the website and links use methods that a large quantum computer could break.
- The warning mark needs a normal Windows (NTFS) drive; FAT32 USB sticks cannot hold it.
- IP addresses, timing and the approximate (compressed) size are visible on the network.
- The website sees when a link is used and roughly how big it is.
- Someone with many network addresses can still get receiving stopped (after 100 wrong
  passwords) or flood it with connections.
- The SPAKE2 library used (`spake2`) says it is not protected against timing attacks. A new
  salt for every connection makes that hard to use here, but nobody has verified it.
- Files are not checked for viruses. Keep Windows Security on.
- An interrupted transfer leaves its partial data, unencrypted, in `.partial-transfers`
  inside the save folder for up to 7 days. With locked files on, there is no resume and no
  partial data.
- History, receipts and the list of known devices are ordinary files in your user folder.
- This is a student project and has not had an independent security audit.

## Browser sharing security

- Traffic is HTTPS (TLS 1.2 or newer) with a new access code each time.
- The certificate is kept, so its SHA-256 fingerprint stays the same. A new browser warning
  on the same network is a reason to stop and check. It changes when the computer gets a
  new IP address, and after a year.
- A device that types 10 wrong codes is locked out; others can still connect.
- Because the certificate is self-signed, someone controlling the network could still try to
  impersonate your computer. Compare the fingerprint, and do not use it on networks you do
  not trust.
- With the code, someone can download the files you shared and ask to upload.

## Limits

- Meant for a local network. Across the internet it needs port forwarding or a VPN.
- Not compatible with the original `0xCipherLink.py` or earlier copies of this version.
- Empty folders and file timestamps are not copied.

## Tests

    python -m unittest -v test_cipherlink test_webshare test_security test_applock

History is kept in `.0xcipherlink_history.jsonl`, and keys, known devices and receipts in
`.0xcipherlink`, both in your home folder.
