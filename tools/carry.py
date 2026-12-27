# /// script
# requires-python = ">=3.11"
# dependencies = ["unicorn==2.1.4", "pyelftools==0.32", "fido2==2.0.0", "cryptography"]
# ///
"""usage: uv run carry.py <old.fap> <new.fap>   stores written by one build are read by the other, in both directions"""

import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("emulate", str(Path(__file__).parent.parent / "tests/emulate.py"))
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
from fido2.ctap2.pin import ClientPin, PinProtocolV1, PinProtocolV2
from fido2.ctap2.blob import LargeBlobs
from fido2.ctap2.credman import CredentialManagement

P = ClientPin.PERMISSION
SALT, BLOB = b"s" * 32 + b"t" * 32, b"b" * 32


def start(fap, files):
    e.FAP = Path(fap)
    flipper = e.Flipper(files)
    print("loaded", flipper.loaded, fap)
    return e.connect(flipper)


def token(ctap, protocol, permission, rp=None):
    return ClientPin(ctap, protocol).get_pin_token("1234", permission, rp)


def uv(ctap, protocol, permission):
    return {
        "pin_uv_param": protocol.authenticate(token(ctap, protocol, permission, e.RP["id"]), e.HASH),
        "pin_uv_protocol": protocol.VERSION,
    }


def make(ctap):
    proto = PinProtocolV2()
    ClientPin(ctap, proto).set_pin("1234")
    creds = []
    for i, (rk, protect) in enumerate([(False, None), (True, None), (True, 3), (False, 3)]):
        ext = {"hmac-secret": True, "credBlob": BLOB}
        if protect:
            ext["credProtect"] = protect
        if rk:
            ext["largeBlobKey"] = True
        creds.append(
            e.register(
                ctap, {**e.USER, "id": b"user-%d" % i}, rk=rk, extensions=ext, **uv(ctap, proto, P.MAKE_CREDENTIAL)
            )
        )
    LargeBlobs(ctap, proto, token(ctap, proto, P.LARGE_BLOB_WRITE)).put_blob(b"k" * 32, bytes(range(256)) * 8)
    return creds


def observe(ctap, creds):
    seen = {}
    for proto in (PinProtocolV1(), PinProtocolV2()):
        pin = ClientPin(ctap, proto)
        for i, credential in enumerate(creds):
            for with_uv in (False, True):
                if i >= 2 and not with_uv:
                    e.raises(e.CtapError.ERR.NO_CREDENTIALS, e.login, ctap, credential)
                    continue
                auth = uv(ctap, proto, P.GET_ASSERTION) if with_uv else {}
                key_agreement, shared = pin._get_shared_secret()
                salt = proto.encrypt(shared, SALT)
                ext = {
                    "hmac-secret": {1: key_agreement, 2: salt, 3: proto.authenticate(shared, salt), 4: proto.VERSION},
                    "credBlob": True,
                }
                if i in (1, 2):
                    ext["largeBlobKey"] = True
                a = e.login(ctap, credential, extensions=ext, **auth)
                out = a.auth_data.extensions
                assert out["credBlob"] == BLOB
                seen[i, with_uv, proto.VERSION] = (
                    proto.decrypt(shared, out["hmac-secret"]),
                    a.large_blob_key,
                    a.user and a.user["id"],
                )
    for i in range(len(creds)):
        assert seen[i, True, 1] == seen[i, True, 2]
        if i < 2:
            assert seen[i, False, 1] == seen[i, False, 2] and seen[i, False, 1][0] != seen[i, True, 1][0]
    proto = PinProtocolV2()
    manager = CredentialManagement(ctap, proto, token(ctap, proto, P.CREDENTIAL_MGMT))
    rps = manager.enumerate_rps()
    seen["rps"], seen["creds"], seen["meta"] = (
        rps,
        manager.enumerate_creds(rps[0][CredentialManagement.RESULT.RP_ID_HASH]),
        manager.get_metadata(),
    )
    seen["blob"] = LargeBlobs(ctap, proto).get_blob(b"k" * 32)
    info = ctap.get_info()
    seen["info"] = info.options, info.remaining_disc_creds
    return seen


for first, second in ((sys.argv[1], sys.argv[2]), (sys.argv[2], sys.argv[1])):
    files = {}
    creds = make(start(first, files))
    before = observe(start(first, files), creds)
    after = observe(start(second, files), creds)
    assert before == after, [(k, before[k], after[k]) for k in before if before[k] != after[k]]
    assert len(before["creds"]) == 2 and before["blob"] == bytes(range(256)) * 8
    late = start(second, files)
    e.register(late, {**e.USER, "id": b"late"}, rk=True, **uv(late, PinProtocolV2(), P.MAKE_CREDENTIAL))
    assert (
        CredentialManagement(late, PinProtocolV2(), token(late, PinProtocolV2(), P.CREDENTIAL_MGMT)).get_metadata()[1]
        == 3
    )
    print("ok", Path(first).name, "->", Path(second).name, len(before), "observations equal")
