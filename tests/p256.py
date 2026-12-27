# /// script
# requires-python = ">=3.11"
# dependencies = ["unicorn==2.1.4", "pyelftools==0.32", "cryptography"]
# ///
"""Assembles src/p256.s on its own and checks it on a Cortex-M4 emulator against Python integers, cryptography and public test vectors.

uv run tests/p256.py [test vector directory] [--elf built ELF] [--count N]
"""

import argparse
import hashlib
import json
import random
import re
import statistics
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
from unicorn import arm_const
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_M4

HERE = Path(__file__).parent
REGISTERS = [getattr(arm_const, f"UC_ARM_REG_R{i}") for i in range(13)]
P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
MUL, SUB, ADD = 0, 2, 3
STACK, ARGS, END = 0x30000000, 0x31000000, 0x32000000
SHA256 = ec.ECDSA(Prehashed(hashes.SHA256()))


def build(directory):
    """Assembles only src/p256.s."""
    source, elf = Path(directory, "p256.rs"), f"{directory}/p256.elf"
    source.write_text(
        "#![no_std]\n#![no_main]\n#[panic_handler] fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }\n"
        f'core::arch::global_asm!(include_str!("{HERE.parent}/src/p256.s"), options(raw));\n'
    )
    command = "rustc --edition 2024 --crate-type bin --target thumbv7em-none-eabihf -C target-cpu=cortex-m4"
    command += " -C link-arg=-Ttext=0x20000000 -C link-arg=--no-gc-sections"
    subprocess.run(["mise", "exec", "--", *command.split(), "-o", elf, source], check=True, cwd=HERE.parent)
    return elf


class Device:
    def __init__(self, elf):
        self.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
        for base in (0, 0x20000000, STACK, ARGS, END):
            uc.mem_map(base, 0x40000)
        with open(elf, "rb") as f:
            image = ELFFile(f)
            for section in image.iter_sections():
                if section["sh_flags"] & 2:
                    uc.mem_write(section["sh_addr"], section.data())
            self.symbols = {s.name: s["st_value"] for s in image.get_section_by_name(".symtab").iter_symbols()}

    def call(self, name, *args):
        """Integers are passed as they are, bytes as the address where they are placed."""
        args = list(args)
        for i, value in enumerate(args):
            if isinstance(value, bytes):
                self.uc.mem_write(ARGS + 0x1000 * i, value)
                value = ARGS + 0x1000 * i
            args[i] = value
        # The callee must preserve the registers it should, and must not rely on registers that were not passed
        junk = [random.getrandbits(32) for _ in range(13)]
        for register, value in zip(REGISTERS, args + junk[len(args) :]):
            self.uc.reg_write(register, value)
        self.uc.reg_write(UC_ARM_REG_SP, STACK + 0x40000)
        self.uc.reg_write(UC_ARM_REG_LR, END | 1)
        self.uc.emu_start(self.symbols[name] | 1, END)
        assert [self.uc.reg_read(r) for r in REGISTERS[4:12]] == junk[4:12]
        assert self.uc.reg_read(UC_ARM_REG_SP) == STACK + 0x40000
        return self.uc.reg_read(UC_ARM_REG_R0)

    def get(self, index):
        return int.from_bytes(self.uc.mem_read(ARGS + 32 * index, 32), "little")

    def set(self, index, value):
        self.uc.mem_write(ARGS + 32 * index, num(value))

    def field(self, kind, a, b, order):
        """r2 = r0 ? r1. The highest bit marks the last instruction."""
        self.set(0, a)
        self.set(1, b)
        program = struct.pack("<H", 1 << 15 | kind << 13 | 0 << 9 | 1 << 5 | 2 << 1)
        self.uc.mem_write(ARGS + 0x1000, program)
        self.call("p256_run", ARGS, ARGS + 0x1000, self.symbols["p256_n" if order else "p256_p"])
        return self.get(2)

    def multiply(self, k, point=None):
        self.uc.mem_write(ARGS, b"\xa5" * 512)
        self.call("p256_reset", ARGS)
        if point:
            self.set(13, point[0])
            self.set(14, point[1])
        return self.multiply_again(k)

    def multiply_again(self, k):
        self.set(3, k)
        ok = self.call("p256_multiply", ARGS)
        assert ok in (0, 1)
        return (self.get(0), self.get(1)) if ok else None

    def sign(self, d, z, k):
        assert self.multiply(k)
        return self.sign_x(self.get(0), d, z, k)

    def sign_x(self, x, d, z, k):
        for index, value in (0, x), (2, k), (4, d), (5, z):
            self.set(index, value)
        return (self.get(0), self.get(1)) if self.call("p256_sign", ARGS) else None


def num(value):
    return value.to_bytes(32, "little")


def double_or_add(a, b):
    """Textbook point addition in plain Python integers. None is the point at infinity."""
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = (3 * a[0] ** 2 - 3) * pow(2 * a[1], -1, P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (slope**2 - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def scalar_multiply(k, point):
    total = None
    while k:
        if k & 1:
            total = double_or_add(total, point)
        point, k = double_or_add(point, point), k >> 1
    return total


def edge_values(m):
    """Values at the edges of carries and reductions. Random ones hit them only about once in 2^32."""
    values = {0, 1, 2, 3, m - 1, m - 2, m - 3, m // 2, m // 2 + 1, 2**256 - m, 2**256 - m - 1, 2**256 - m + 1}
    for word in range(8):
        values |= {2 ** (32 * word), 2 ** (32 * word) - 1, 2 ** (32 * word) + 1, (2**32 - 1) << 32 * word}
        values |= {m - v for v in list(values) if v} | {m ^ ((2**32 - 1) << 32 * word)}
    return sorted(v for v in values if 0 <= v < m)


def random_value(m):
    """Mixes all zeros, all ones and random values word by word."""
    if random.random() < 0.5:
        return random.randrange(m)
    words = [random.choice((0, 2**32 - 1, 1, 2**31, random.getrandbits(32))) for _ in range(8)]
    return sum(w << 32 * i for i, w in enumerate(words)) % m


def check_field(device, count):
    total = 0
    for order, m in ((False, P), (True, N)):
        inverse = pow(2**256, -1, m)
        expected = {
            MUL: lambda a, b: a * b * inverse % m,
            ADD: lambda a, b: (a + b) % m,
            SUB: lambda a, b: (a - b) % m,
        }
        edges = edge_values(m)
        pairs = [(a, b) for a in edges for b in edges]
        pairs += [(random_value(m), random_value(m)) for _ in range(count)]
        for a, b in pairs:
            for kind, function in expected.items():
                got = device.field(kind, a, b, order)
                assert got == function(a, b), (order, kind, hex(a), hex(b), hex(got))
        # Out-of-range inputs that callers rely on: hashes and x coordinates may be m or more (below 2^256)
        big = [v for v in [m, m + 1, 2**256 - 1, 2**256 - 2, *(random.randrange(m, 2**256) for _ in range(20))]]
        for a in big:
            assert device.field(ADD, a, 0, order) == a - m
            assert device.field(SUB, a, a - m, order) == m
            for b in [*edges, *(random_value(m) for _ in range(20))]:
                assert device.field(MUL, a, b, order) == a * b * inverse % m, (hex(a), hex(b))
        total += len(pairs) * 3 + len(big) * (len(edges) + 22)
    print(f"ok products, sums and differences mod p / mod n: {total}")


def check_is_scalar(device):
    values = [0, 1, 2, 2**32, 2**255, N - 1, N, N + 1, P, 2**256 - 1, *(random.getrandbits(256) for _ in range(200))]
    values += [N ^ (1 << i) for i in range(256)] + [1 << i for i in range(256)]
    for v in values:
        assert device.call("p256_is_scalar", num(v)) == (0 < v < N), hex(v)
        device.call("p256_reverse", num(v), ARGS + 0x1000)
        assert device.uc.mem_read(ARGS + 0x1000, 32) == v.to_bytes(32, "big")
    print(f"ok private key range: {len(values)}")


def check_multiply(device, count):
    small = [1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 2**32 - 1, 2**32, 2**64 + 1, 2**128, 2**255, 2**255 - 1]
    edge_scalars = small + [N - k for k in small if k < 100] + [N // 2, N // 2 + 1]
    scalars = edge_scalars + [random_value(N) or 1 for _ in range(count)]
    for k in scalars:
        got = device.multiply(k)
        public = ec.derive_private_key(k, ec.SECP256R1()).public_key().public_numbers()
        assert got == (public.x, public.y) == scalar_multiply(k, G), hex(k)
        assert device.multiply_again(k) == got  # the point to multiply is still there
    # Multiples that pass through the point at infinity or add a point to itself.
    # is_scalar keeps callers from using them, but the formula is right here too
    x, y = scalar_multiply(5, G)
    for point in G, (x, y), (x, P - y):
        assert device.multiply(N - 1, point) == (point[0], P - point[1])
        assert device.multiply(N + 1, point) == point
        assert device.multiply(N + 2, point) == scalar_multiply(2, point)
        assert device.multiply(2**256 - 1, point) == scalar_multiply((2**256 - 1) % N, point)
        for k in 0, N:  # the point at infinity becomes (0, 0)
            assert device.multiply(k, point) == (0, 0)
    for i in range(count):
        d, e = random.choice(scalars), random_value(N) or 1
        peer = ec.derive_private_key(e, ec.SECP256R1()).public_key()
        point = peer.public_numbers().x, peer.public_numbers().y
        shared = ec.derive_private_key(d, ec.SECP256R1()).exchange(ec.ECDH(), peer)
        got = device.multiply(d, point)
        assert got[0].to_bytes(32, "big") == shared, (hex(d), hex(e))
        assert got == scalar_multiply(d * e % N, G)
        # a different y is not on the curve
        for bad in (
            (point[0], point[1] ^ 1 << random.randrange(256)),
            (point[0] ^ 1 << random.randrange(256), point[1]),
        ):
            on_curve = max(bad) < P and (bad[1] ** 2 - bad[0] ** 3 + 3 * bad[0] - B) % P == 0
            assert (device.multiply(1, bad) is not None) == on_curve
    print(f"ok point multiplication: {len(scalars)}, key agreement: {count}")


def check_points(device):
    """Checks on received points. Out-of-range coordinates are rejected even if subtracting p would give a point on the curve."""
    zero = pow(B, (P + 1) // 4, P)  # the point with x = 0
    assert device.multiply(1, (0, zero)) == (0, zero) and device.multiply(1, (0, P - zero)) == (0, P - zero)
    assert device.multiply(3, (0, zero)) == scalar_multiply(3, (0, zero))
    small = []
    for x in range(1, 60):  # points whose x + p fits in 2^256
        y = pow(x**3 - 3 * x + B, (P + 1) // 4, P)
        if y * y % P == (x**3 - 3 * x + B) % P:
            small.append((x, y))
            assert device.multiply(1, (x, y)) == (x, y)
            assert device.multiply(1, (x + P, y)) is None
    assert device.multiply(1, (P, zero)) is None
    bad = [(0, 0), (0, 1), (1, 0), (P, P), (P - 1, P - 1), (2**256 - 1, 2**256 - 1), (G[0], 0), (0, G[1])]
    bad += [(G[1], G[0]), (G[0], G[1] + 1), (G[0], G[1] - 1), (P, 0), (0, P), (G[0], 2**256 - 1)]
    for point in bad:
        assert device.multiply(1, point) is None, point
    # For points whose y + p fits in 2^256, choose y and solve the cubic
    found = 0
    for y in range(1, 40):
        for x in cubic_roots(B - y * y):
            assert (y * y - x**3 + 3 * x - B) % P == 0
            assert device.multiply(1, (x, y)) == (x, y) and device.multiply(1, (x, y + P)) is None
            found += 1
    assert small and found
    print(f"ok checks on received points (small x: {len(small)}, small y: {found})")


def cubic_roots(c):
    """The roots of x^3 - 3x + c = 0 (mod p). Takes gcd(X^p - X, f), then splits it."""

    def reduce(f, g):
        f = f[:]
        while len(f) >= len(g):
            k = f[-1] * pow(g[-1], -1, P) % P
            for i, v in enumerate(g):
                f[len(f) - len(g) + i] = (f[len(f) - len(g) + i] - k * v) % P
            f.pop()
        while f and f[-1] == 0:
            f.pop()
        return f

    def product(f, g):
        out = [0] * (len(f) + len(g) - 1 if f and g else 0)
        for i, a in enumerate(f):
            for j, b in enumerate(g):
                out[i + j] = (out[i + j] + a * b) % P
        return out

    def power(base, e, f):
        result = [1]
        for bit in bin(e)[2:]:
            result = reduce(product(result, result), f)
            if bit == "1":
                result = reduce(product(result, base), f)
        return result

    def gcd(f, g):
        while g:
            f, g = g, reduce(f, g)
        return f

    def minus(f, g):
        size = max(len(f), len(g))
        out = [((f + [0] * size)[i] - (g + [0] * size)[i]) % P for i in range(size)]
        while out and out[-1] == 0:
            out.pop()
        return out

    def split(f):
        if len(f) <= 1:
            return []
        if len(f) == 2:
            return [-f[0] * pow(f[1], -1, P) % P]
        while True:
            part = gcd(f, minus(power([random.randrange(P), 1], (P - 1) // 2, f), [1]))
            if 1 < len(part) < len(f):
                rest = f[:]
                roots = split(part)
                for r in roots:  # synthetic division
                    out, carry = [], 0
                    for v in reversed(rest):
                        carry = (carry * r + v) % P
                        out.append(carry)
                    rest = out[:-1][::-1]
                return roots + split(rest)

    f = [c % P, P - 3, 0, 1]
    return split(gcd(f, minus(power([0, 1], P, f), [0, 1])))


def check_sign(device, count):
    ends = [1, 2, N - 1, N - 2, N // 2]
    cases = [(d, z, k) for d in ends for z in (0, 1, N - 1, N, N + 1, 2**256 - 1) for k in ends]
    cases += [(random_value(N) or 1, random.getrandbits(256), random_value(N) or 1) for _ in range(count)]
    for d, z, k in cases:
        x = scalar_multiply(k, G)[0]
        r = x % N
        s = pow(k, -1, N) * (z + r * d) % N
        assert device.sign(d, z, k) == (r, s), (hex(d), hex(z), hex(k))
        public = ec.derive_private_key(d, ec.SECP256R1()).public_key()
        public.verify(encode_dss_signature(r, s), z.to_bytes(32, "big"), SHA256)
    # Values random tests never hit: s = 0, r = 0, x at least n
    d, k = 7, 5
    assert device.sign(d, -(scalar_multiply(k, G)[0] % N) * d % N, k) is None
    for x in (0, N, 1, N + 1, N - 1, P - 1):
        expected = (x % N, pow(k, -1, N) * (3 + x * d) % N) if x % N else None
        assert device.sign_x(x, d, 3, k) == expected, hex(x)
    print(f"ok signatures: {len(cases)}")


def check_constant_time(device):
    """Changing secret values must not change the sequence of executed or accessed addresses."""
    state = hashlib.sha256()
    device.uc.hook_add(UC_HOOK_CODE, lambda uc, address, size, _: state.update(struct.pack("<I", address)))
    device.uc.hook_add(
        UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
        lambda uc, access, address, size, value, _: state.update(struct.pack("<II", address, access << 8 | size)),
    )

    def trace(function, *args):
        nonlocal state
        state = hashlib.sha256()
        assert function(*args)
        return state.digest()

    secrets = [1, 2, 3, N - 1, N - 2, 2**255, 2**128 - 1, *(random_value(N) or 1 for _ in range(3))]
    assert len({trace(device.multiply, k) for k in secrets}) == 1
    assert len({trace(device.multiply, k, (G[0], P - G[1])) for k in secrets}) == 1
    assert len({trace(device.sign, d, 5, k) for d, k in zip(secrets, reversed(secrets))}) == 1
    assert len({trace(device.call, "p256_is_scalar", num(d)) for d in secrets}) == 1
    print(f"ok instruction and memory access sequences do not depend on secrets ({len(secrets)} values)")


def check_power(device):
    """The number of 1 bits written (a rough proxy for power consumption) must not reveal whether P or -P is added.
    It is only a proxy, not a measurement on a real device."""
    steps = []
    at = device.symbols["p256_step"] & ~1
    device.uc.hook_add(UC_HOOK_CODE, lambda *_: steps.append(0), begin=at, end=at)

    def write(uc, access, address, size, value, _):
        if steps:
            steps[-1] += (value & 0xFFFFFFFF).bit_count()

    device.uc.hook_add(UC_HOOK_MEM_WRITE, write)
    for _ in range(4):
        steps.clear()
        k = random.randrange(1, N)
        assert device.multiply(k)
        assert len(steps) == 256
        e = ((k - 1) * pow(2, -1, N) + 2**255) % N
        groups = [], []
        for i, weight in list(enumerate(steps))[1:-1]:  # the first starts from the point at infinity, and the last includes cleanup
            groups[e >> (255 - i) & 1].append(weight)
        (a, b), (va, vb) = map(statistics.mean, groups), map(statistics.variance, groups)
        distance = abs(a - b) / (va / len(groups[0]) + vb / len(groups[1])) ** 0.5
        assert distance < 6, (hex(k), a, b, distance)
    print("ok the power proxy does not separate the key bits")


def check_vectors(device, directory):
    """Known answers from NIST CAVP and Wycheproof. Extract these into the directory given as an argument:

    From https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program:
    186-4ecdsatestvectors.zip (KeyPair.rsp, PKV.rsp, SigGen.txt) and
    ecccdhtestvectors.zip (KAS_ECC_CDH_PrimitiveTest.txt).
    From https://github.com/C2SP/wycheproof: testvectors_v1/ecdh_secp256r1_ecpoint_test.json
    """
    counts = {}
    for path in sorted(directory.rglob("*")):
        name, done = path.name, 0
        if name == "SigGen.txt":
            section = path.read_text().split("[P-256,SHA-256]")[1].split("[P-")[0]
            pattern = r"Msg = (\w+)\s+d = (\w+)\s+Qx = (\w+)\s+Qy = (\w+)\s+k = (\w+)\s+R = (\w+)\s+S = (\w+)"
            for m in re.finditer(pattern, section):
                d, x, y, k, r, s = (int(v, 16) for v in m.groups()[1:])
                z = int.from_bytes(hashlib.sha256(bytes.fromhex(m[1])).digest(), "big")
                assert device.multiply(d) == (x, y) and device.sign(d, z, k) == (r, s)
                done += 1
        elif name == "KeyPair.rsp":
            section = path.read_text().split("[P-256]")[1].split("[P-")[0]
            for m in re.finditer(r"d = (\w+)\s+Qx = (\w+)\s+Qy = (\w+)", section):
                d, x, y = (int(v, 16) for v in m.groups())
                assert device.multiply(d) == (x, y)
                done += 1
        elif name == "PKV.rsp":
            section = path.read_text().split("[P-256]")[1].split("[P-")[0]
            for m in re.finditer(r"Qx = (\w+)\s+Qy = (\w+)\s+Result = (\w)", section):
                x, y = int(m[1], 16), int(m[2], 16)
                valid = max(x, y) < 2**256 and device.multiply(1, (x, y)) is not None
                assert valid == (m[3] == "P"), m[0]
                done += 1
        elif name == "KAS_ECC_CDH_PrimitiveTest.txt":
            section = path.read_text().split("[P-256]")[1].split("[P-")[0]
            pattern = r"QCAVSx = (\w+)\s+QCAVSy = (\w+)\s+dIUT = (\w+)\s+QIUTx = (\w+)\s+QIUTy = (\w+)\s+ZIUT = (\w+)"
            for m in re.finditer(pattern, section):
                qx, qy, d, x, y, z = (int(v, 16) for v in m.groups())
                assert device.multiply(d) == (x, y) and device.multiply(d, (qx, qy))[0] == z
                done += 1
        elif name == "ecdh_secp256r1_ecpoint_test.json":
            for group in json.loads(path.read_text())["testGroups"]:
                for test in group["tests"]:
                    point = bytes.fromhex(test["public"])
                    d = int(test["private"], 16)
                    if len(point) != 65 or point[0] != 4 or not 0 < d < N:
                        continue  # compressed points and the like never reach this implementation, which takes two coordinates
                    got = device.multiply(d, (int.from_bytes(point[1:33], "big"), int.from_bytes(point[33:], "big")))
                    if test["result"] == "invalid":
                        assert got is None, test
                    else:
                        assert got[0] == int(test["shared"], 16), test
                    done += 1
        if done:
            counts[name] = done
    assert counts, "no test vectors found"
    print("ok known answers", counts)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("vectors", nargs="?", type=Path)
    parser.add_argument("--elf")
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--seed", type=int, default=random.randrange(2**32))
    options = parser.parse_args()
    random.seed(options.seed)
    print("seed", options.seed)
    with tempfile.TemporaryDirectory() as directory:
        elf = options.elf or build(directory)
        device = Device(elf)
        check_field(device, options.count * 20)
        check_is_scalar(device)
        check_points(device)
        check_multiply(device, options.count)
        check_sign(device, options.count)
        if options.vectors:
            check_vectors(device, options.vectors)
        else:
            print("skipped known answers (no directory given)")
        check_constant_time(Device(elf))
        check_power(Device(elf))


if __name__ == "__main__":
    sys.exit(main())
