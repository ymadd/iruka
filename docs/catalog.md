# Iruka Passkey

Turns your Flipper Zero into a FIDO2 security key for passkeys, two-factor sign-in and SSH, over USB or NFC.

**Experimental.** Not FIDO certified and not independently audited. Always keep another way to sign in.

## How to use

- Open the app and connect the Flipper over USB, or hold it to an Android phone.
- Add it as a security key on a site that supports FIDO2.
- Over USB, check the site name on the screen and press OK to approve.
- Over NFC, holding the Flipper to the phone is the approval. No button is needed.
- Press Left on the home screen to see, rename and delete your keys, and Right to open the settings.

## Security

- The Flipper Zero has no secure element. Anyone who has your unlocked Flipper can use or copy your keys. Lock it with a PIN.
- Close the app when you are not using it, and turn NFC off in the settings if you do not need it.
- If your Flipper is stolen, remove it from your accounts right away.

The [project page](https://github.com/ymadd/iruka) has the SSH setup, compatibility and the full list of limits.
