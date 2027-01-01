# Privacy

Last updated: 2 January 2027

0xCipherLink is a program and a website for sending files privately. Its author runs no
server for it, collects nothing about you, and has no adverts or tracking.

## The Windows program

- Files travel between the two computers (or to a phone on the same network), encrypted.
  If you choose to send by link, the encrypted files go to the website address **you**
  typed in.
- These stay on your computer: its keys, your settings, the list of devices you have
  exchanged files with (name, key, network address), and, while history is switched on, a
  history of transfers and signed receipts (date, other side's name, file names, sizes,
  where they were saved). You can switch history off or clear it. Receipts are files in the
  `.0xcipherlink` folder in your user folder; delete them there.

## The website

Each website belongs to the person who set it up, on their own Cloudflare account. That
person is responsible for it. Cloudflare runs the computers and handles visitors' network
(IP) addresses under its own privacy policy.

- **Files sent by link** are encrypted in your browser. The website stores only the
  encrypted parts, for at most 1 hour, 1 day or 7 days, as the sender chose.
- **Direct sending** does not store the files. The two browsers connect to each other, so
  each side can see the other's network (IP) address. Cloudflare's STUN service is used to
  find a route. The website holds encrypted connection details; they stop working after an
  hour and are deleted when the transfer ends or when a later link is made.
- **Sign-in** with an e-mail: the account is set up by the website's owner. If you switch on
  fingerprint or face sign-in, the website stores your e-mail and a public key. Your finger
  or face never leaves your device. You can switch it off on the website.
- **After several wrong passwords**, a scrambled form (hash) of your network address is
  kept for 15 minutes to block further guesses.
- **Your browser** keeps your signing key, the senders you chose to remember, and, until
  you close the tab, your sign-in. There are no cookies.

## Questions

Open an issue: https://github.com/anilkumar118/cipherlink/issues
