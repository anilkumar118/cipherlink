# Removing the blue "Windows protected your PC" warning

Windows shows the warning because the .exe you download from GitHub is not signed.

## Way 1: Microsoft Store (free)

Microsoft signs Store apps itself. People who install from the Store get no blue warning.
The .exe on GitHub stays unsigned.

Only you can do steps 2 and 3. Never send your ID, selfie or password to anyone.

1. **Choose your own app name.** "0xCipherLink" is the name of another person's project
   (see the credit line in the README), so pick a different one for the Store.
2. Go to https://storedeveloper.microsoft.com and press **Get started for free**. Choose
   **Individual developer** and sign in with a Microsoft account.
3. Prove who you are with a government ID and a selfie, then open Partner Center.
4. Create a new app and reserve your name. Open the app's **Product identity** page.
5. On GitHub, open `app/store/identity.json`, press the pencil, and paste the values:

   | In identity.json         | From Partner Center                             |
   |--------------------------|-------------------------------------------------|
   | `name`                   | Package/Identity/Name                           |
   | `publisher`              | Package/Identity/Publisher (starts with `CN=`)  |
   | `publisher_display_name` | Package/Properties/PublisherDisplayName         |
   | `display_name`           | The app name you reserved                       |

6. On GitHub: **Actions** > **Build** > **Run workflow**. Write a number such as `1.1.0`.
   When it finishes, open that run and download **CipherLink-windows**. The file ending in
   `.msix` inside is your Store package.
7. In Partner Center, start a submission and upload the `.msix`. Give this privacy address:
   `https://github.com/anilkumar118/cipherlink/blob/main/PRIVACY.md`
8. If asked why it needs `runFullTrust`, write: *This is a normal Windows desktop program
   packaged as MSIX. It needs full trust to run as a desktop program.*
9. Add a description and screenshots, answer the age questions, and submit. Microsoft
   reviews it and can refuse it; their message says why.

Each new Store version needs a higher number.

## Way 2: SignPath Foundation (free, for later)

SignPath signs open-source programs, including the .exe on GitHub. It asks that a project
is already released and has some reputation, and a person approves each application, so a
new project may be refused. Read https://signpath.org/terms and apply once people use yours.

---

These steps have not yet been tried with a real Store account. Button names may differ.
