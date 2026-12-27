![Platform: Flipper Zero](https://img.shields.io/badge/platform-Flipper%20Zero-FF8A2C)
![Protocol: FIDO2 / CTAP 2.1](https://img.shields.io/badge/protocol-FIDO2%20%2F%20CTAP%202.1-164D78)
![Transports: USB + NFC](https://img.shields.io/badge/transports-USB%20%2B%20NFC-164D78)
![Language: Rust](https://img.shields.io/badge/language-Rust-B7410E)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)

![Iruka Passkey: FIDO2 security key for Flipper Zero](docs/images/banner.png)

**Iruka Passkey** turns your Flipper Zero into a FIDO2 security key. Use it for passkeys,
two-factor sign-in and SSH, over USB or NFC. *Iruka* (イルカ) is Japanese for dolphin.

It is written in Rust on top of a slimmed-down copy of Google's
[OpenSK](https://github.com/google/OpenSK), and fits in about 58 KB of RAM, plus stack and heap.

> [!WARNING]
> **Experimental.** Not FIDO certified and not independently audited. Always keep another way to sign in.

## Showcase

<table>
  <tr>
    <td><img src="docs/images/ready.png" alt="Home screen: Ready, USB / NFC" width="280"></td>
    <td><img src="docs/images/login.png" alt="Sign-in request from github.com with Deny and OK" width="280"></td>
    <td><img src="docs/images/keys.png" alt="List of saved keys" width="280"></td>
  </tr>
  <tr>
    <td align="center">Waiting for a request</td>
    <td align="center">Approving a sign-in</td>
    <td align="center">Saved keys</td>
  </tr>
  <tr>
    <td><img src="docs/images/ssh-key.png" alt="Details of an SSH key marked Needs PC file" width="280"></td>
    <td><img src="docs/images/delete.png" alt="Delete confirmation that needs a long press" width="280"></td>
    <td><img src="docs/images/settings.png" alt="Settings: NFC, PIN, PIN lock, Erase all keys" width="280"></td>
  </tr>
  <tr>
    <td align="center">An SSH key: useless without its PC file</td>
    <td align="center">Hold OK to delete</td>
    <td align="center">Settings</td>
  </tr>
</table>

## Highlights

- 🔑 **Passkeys on the device.** List, rename and delete them on the Flipper or from your PC.
- 🖥️ **SSH keys in two halves.** A key works only with both the file on your PC *and* your Flipper.
- 📱 **Tap to sign in.** NFC works with Android; the Flipper vibrates on each approval.
- 🔒 **Encrypted storage.** Saved keys are encrypted with a key unique to your Flipper.

## Quick start

You need the official firmware **1.5.1** (API 88).

1. Download `iruka.fap` from the [latest release](https://github.com/ymadd/iruka/releases/latest).
2. Copy it to `apps/USB/` on the SD card, for example with qFlipper.
3. Open **Iruka Passkey** on the Flipper and connect it over USB.
4. Add it as a security key on a site that supports FIDO2, and press OK when the site's name appears.

## Daily use

| | |
|---|---|
| **USB** | Check the site name, then press OK to approve, or ← / Back to deny. |
| **NFC** | **Holding the Flipper to the phone is the approval.** No button is needed. |
| **← or OK** (home) | Open the key list. OK shows a key; from there, ← deletes and → renames. |
| **→** (home) | Open the settings. |
| **Erase everything** | Always needs a long press on OK, even over NFC. |

Close the app when you are not using it, and lock your Flipper with a PIN.

### Security key or passkey?

| | Security key | Passkey |
|---|---|---|
| Typical use | Second step after a password | Sign in without a password |
| In the Flipper's key list | No: the site keeps the encrypted key | Yes |
| Uses one of the 64 slots | No | Yes |
| Needs a PIN on Iruka | Usually not | Usually yes |

**Seeing `.dummy` instead of a site name?** Your browser has decided that this key cannot complete the
request. Often the site wants a passkey and Iruka has no PIN. Press Back, then choose another way to sign
in: password first, security key second.

## SSH

```bash
ssh-keygen -t ecdsa-sk -O application=ssh:home-server
```

The private key is encrypted with two secrets: a random value that exists only in the key file on your PC,
and the key unique to your Flipper. Someone who copies just one of them cannot sign in.

- **Set a passphrase on the key file.** Without one, the PC's half is stored in plain text.
- If you lose the file, the key is gone. Make one key per PC.
- Deleting the key on the Flipper stops it from working. **Also remove it from `authorized_keys`**, because an
  old copy of the SD card could bring it back.
- These keys work over USB only.
- With `-O resident`, the key is stored as a passkey instead and needs only the Flipper.

## Compatibility

| | Status |
|---|---|
| CTAP 2.0 / 2.1 over USB and NFC | ✅ Supported |
| PIN (protocols 1 and 2) | ✅ Supported |
| Passkeys and SSH keys | ✅ 64 in total |
| `credProtect`, `hmac-secret`, `credBlob`, `largeBlobKey` | ✅ Supported |
| OpenSSH 10.6, `ecdsa-sk` | ✅ Tested on a real Flipper over USB |
| Android NFC | ✅ Tested on one phone, with an earlier build |
| iPhone NFC | ❔ Not tested |
| U2F, Ed25519 (`ed25519-sk`), ES384 | ❌ Not included |

## Security: read this first

The Flipper Zero has no secure element. Iruka protects you from phishing and from a stolen SD card.
It does **not** protect you from someone who has your unlocked Flipper.

- 🔓 **An unlocked Flipper can be cloned.** With the app closed, software on a connected PC can copy every key
  without a button press or the FIDO PIN. Locking the Flipper with its own PIN stops that route.
- 🚨 **A stolen Flipper means stolen keys.** Remove it from your accounts right away. An SSH key still needs its
  PC file.
- 📡 **NFC needs no button.** While the app is open, anyone who gets close enough can register or sign in.
  Some sites also ask for the PIN. Turn NFC off in the settings if you do not use it.
- 💾 **SD card data can be rolled back.** Someone who can write to the card cannot read the keys, but can restore
  old data or remove the FIDO PIN.
- 🔢 **PIN lock covers only the key list and settings on the screen.** It does not guard sign-ins or USB access.
- 🧮 **The P-256 code is our own assembly.** It passes the NIST and Wycheproof vectors, and an emulator check shows
  that its steps do not depend on the key. It has no protection against fault attacks and little against power analysis.
- 🔁 **NFC can use up PIN attempts.** Someone nearby can send wrong PINs. After three in a row, the PIN stops working
  until you reopen the app; after eight in total, only erasing everything brings it back.
- 🗑️ **Erased keys can leave traces on the SD card.** Wipe or replace the card before giving it away.

## For developers

<details>
<summary>Build, tests, layout and footprint</summary>

### Build

With [mise](https://mise.jdx.dev) and `python3`. This writes `target/thumbv7em-none-eabihf/release/iruka.fap`,
which the tests use:

```bash
mise exec -- cargo build --release
```

With [uFBT](https://pypi.org/project/ufbt/), the official build tool. It calls `cargo`, so it needs
[rustup](https://rustup.rs). This writes `dist/iruka.fap`, the file in the releases:

```bash
ufbt
```

### Tests

Run the built `.fap` in a Cortex-M4 emulator and drive it with `python-fido2` (about 3 minutes):

```bash
uv run tests/emulate.py
```

If you change `src/p256.s`, also run this. It needs the test vectors listed in `check_vectors`:

```bash
uv run tests/p256.py <vector-directory>
```

Check that two builds can read each other's saved data:

```bash
uv run tools/carry.py <old.fap> <new.fap>
```

### Layout

| Path | Contents |
|---|---|
| `src/` | The app: screens, storage, USB, NFC and cryptography |
| `vendor/` | The modified OpenSK, with a [list of changes](vendor/README.md) |
| `application.fam` | Settings for uFBT. The name, version, stack size and icon are also in `src/rt.rs` |
| `docs/catalog/`, `docs/*.md`, `docs/icon.png` | Files for the Flipper Apps Catalog |
| `tools/link.py` | Turns the linked program into a small `.fap` |
| `tests/` | Emulator and cryptography tests |

### Footprint

| | Bytes |
|---|---|
| Code and data in RAM | 57,880 |
| Stack, peak / reserved | 4,360 / 6,144 |
| Heap, peak in tests | 12,784 |

These are emulator figures. Memory used inside the firmware is not included.

</details>

## License

The built app is covered by **[GPL-3.0](LICENSE)**, because it includes artwork from the official Flipper Zero
U2F app (`src/art_u2f.rs`, also visible in `docs/images/ready.png`). The rest of the source is
[Apache-2.0](vendor/LICENSE), including the OpenSK code in `vendor/`.

Iruka Passkey is an independent project. It is not affiliated with Flipper Devices, Google or the FIDO Alliance.
