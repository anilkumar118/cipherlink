# CipherLink

Encrypted file sharing, as a Windows desktop app and a small website you host yourself.

- **Direct transfer** between two computers on a network: AES-256-GCM, a password exchange
  with SPAKE2, and X25519 together with ML-KEM-768 (post-quantum key exchange).
- **Send by link:** files are locked before they leave your computer, and the receiver needs
  only a browser. Up to 100 MB, on Cloudflare's free plan.
- **Send directly from the website:** browser to browser, any size, nothing stored. Both
  people keep the page open.
- **Fingerprint, face or PIN sign-in** on the website (passkeys).
- Device codes and signatures (Ed25519 and ML-DSA-65, both checked) to show which device sent a file.
- On Windows, received files are marked as coming from outside, and private keys are sealed
  to your account.
- Library versions are fixed and checked by checksum.

## Start

- **App:** install Python 3.10 or newer, then double-click `app/start.bat`.
  Details and limits: [app/README.md](app/README.md).
- **Website:** follow [website/SETUP.txt](website/SETUP.txt).
- **Download:** GitHub can build the Windows program from this code: **Actions** >
  **Build** > **Run workflow**. Signing: [SIGNING.md](SIGNING.md). Privacy:
  [PRIVACY.md](PRIVACY.md).

## Tests

    cd app
    python -m unittest -v test_cipherlink test_webshare test_security test_applock

## Security

No security expert has reviewed this project. Read "What is still not protected" in
[app/README.md](app/README.md) before you trust it with anything important.


## Licence

MIT. See [LICENSE](LICENSE).
