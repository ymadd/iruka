# vendor

Copies of `libraries/opensk` and `libraries/cbor` from [OpenSK](https://github.com/google/OpenSK)
(rev `ad8d921b0685a7d640f1fe5cd96297084673cde5`, Apache-2.0). `cbor` is unchanged. `opensk` has been modified to use
less RAM, to work over NFC, and to support the app's screens and SSH keys:

- **CBOR:** read directly from the received bytes and written directly, without building a tree of values
  (`src/ctap/cbor_map.rs`). Tests check that it accepts exactly what the original `sk-cbor` accepts.
- **Memory:** command parameters are borrowed and large values are not moved. Credentials are walked by one shared
  routine without a `BTreeSet`. The receive buffer is only as long as needed, and is freed before the response is built.
- **Passkey lookup:** an index kept by the storage (`CredentialSummary`) narrows the candidates before anything is read.
  Its entries are 32-bit values, so the contents are compared after reading too.
- **Fuzzing:** the upstream `fuzz/` was removed, because it does not support the rewritten parser.
- **NFC:** `getInfo` lists `nfc` in `transports`. For requests approved just by being near (`Env::approves_by_proximity`)
  while no PIN is set, `getInfo` leaves out `clientPin` (Android can hang otherwise), and overwriting passkeys, setting
  a PIN and rewriting `largeBlob` are rejected (`has_only_proximity`).
- **Screens:** new entry points pass the site name (`Env::set_rp_id`), check and set a PIN typed on the device
  (`ClientPin::verify_local_pin`, `set_local_pin`; the retry counters are shared with USB), erase everything
  (`CtapState::reset`) and abandon an unfinished listing or sign-in (`forget_command`). `credential_store` is public.
- **Split SSH keys** (`is_split`): `ssh:` keys that are not stored as passkeys are encrypted with a key derived from a
  32-byte credential ID that is only returned in the response (`wrap_split_credential`, same format as
  `wrap_credential`), and stored alongside passkeys.
  - The `credential_id` field holds a hash of the ID (`split_credential_tag`). The `wrapped_private_key` field holds a byte
    string instead of an array, which is how these keys are recognized. No field was added, so that earlier versions of
    the app keep them intact when they rewrite a record.
  - They are left out of overwriting, sign-in without a credential ID and `credentialManagement`. Requests approved just
    by being near can neither create nor use them.
  - `key` in `CredentialSummary` is 16 bits.
- **Error codes** for broken stored values can differ from upstream. They are still rejected.

Unchanged from upstream: a PIN token must first be used within 30 seconds, over NFC as well as USB. According to a
comment in the upstream code, the specification allows at most 19.8 seconds over NFC.

**Upstream fixes are not picked up automatically.** Review upstream changes, apply them by hand, then run:

```bash
cd / && cargo +nightly-2026-10-02 test --all-features --manifest-path <this directory>/opensk/Cargo.toml --target-dir /tmp/opensk-test
```
