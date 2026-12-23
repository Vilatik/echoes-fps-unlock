"""Offline side-by-side APK build. No ADB or phone access."""

import hashlib, tempfile, copy, zlib, json, os, re, subprocess
from zipfile import ZipFile
import struct
from pathlib import Path

# The format checks below depend on assertions. Optimized Python strips them.
if not __debug__:
    raise RuntimeError("Python assertions required")
u = struct.unpack_from
P = struct.pack
import argparse
from frame_schedule import APK_SHA, LIB, schedule

# Both IDs have the same encoded length so DEX and resource offsets stay valid.
old = "com.netease.eve.en"
new = "com.netease.eve.y7"
label = "EVE FPS"


def sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


# Read only the binary XML chunks needed by this APK. Keep each attribute's
# byte offset alongside its value so manifest() can redirect individual uses.
def parse(b):
    p = 8
    nodes = []
    while p < len(b):
        # Each chunk starts with its type, header size and total size.
        t, h, l = u("<HHI", b, p)
        # The string pool stores offsets relative to the start of its string data.
        if t == 1:
            c, styles, flags, start, styleStart = u("<5I", b, p + 8)
            assert p == 8 and h == 28 and styles == flags == 0 and start == 28 + c * 4

            def string(i):
                a = p + start + u("<I", b, p + h + i * 4)[0]
                if flags & 256:
                    # Skip the UTF-16 length and UTF-8 byte count. Each uses one
                    # or two bytes depending on the high bit of its first byte.
                    a += 1 + (b[a] >> 7)
                    a += 1 + (b[a] >> 7)
                    return b[a : b.index(b"\0", a)].decode()
                size = u("<H", b, a)[0]
                return b[a + 2 : a + 2 + size * 2].decode("utf-16le")

            strings = [string(i) for i in range(c)]
            poolend = p + l
        # A start element (0x0102) carries a table of typed attributes.
        if t == 258:
            off, sz, count = u("<3H", b, p + h + 8)
            node = strings[u("<I", b, p + h + 4)[0]]
            attrs = {}
            for i in range(count):
                at = p + h + off + i * sz
                key, val, kind, v = u("<IIII", b, at + 4)
                attrs[strings[key]] = (strings[v] if kind >> 24 == 3 else hex(v), at)
            nodes.append((node, attrs))
        p += l

    return nodes, strings, poolend


def inventory(nodes):
    auth = set()
    permissions = set()
    classes = []
    for n, a in nodes:
        if n == "provider":
            auth.update(a["authorities"][0].split(";"))
        if n == "permission":
            permissions.add(a["name"][0])
        if n in ("application", "activity", "provider", "receiver", "service"):
            classes.append(a["name"][0])
    return auth, permissions, classes


def manifest(b):
    nodes, strings, end = parse(b)
    before = inventory(nodes)
    data = bytearray(b)
    count = len(strings)
    extra = bytearray()
    offsets = []

    # Several attributes can share one string. Append a UTF-16 entry and
    # redirect only the selected attribute's raw and typed string indices.
    def change(a, k, text):
        idx = count + len(offsets)
        offsets.append(end - (8 + 28 + count * 4) + len(extra))
        extra.extend(P("<H", len(text)) + text.encode("utf-16le") + b"\0\0")
        struct.pack_into("<III", data, a[k][1] + 8, idx, 0x03000008, idx)

    for n, a in nodes:
        if n == "manifest":
            assert a["package"][0] == old and "sharedUserId" not in a
            change(a, "package", new)
        if n == "application":
            change(a, "label", label)
        if n == "provider":
            v = a["authorities"][0]
            change(
                a,
                "authorities",
                (
                    v.replace(old, new)
                    if v.startswith(old + ".")
                    else new + ".facebook.provider"
                ),
            )
        for k, (v, _) in a.items():
            if k == "taskAffinity":
                change(a, k, new + "." + v.lstrip("."))
            if (
                k == "permission"
                or (k == "name" and n in ("uses-permission", "permission"))
                or k == "host"
            ):
                if old in v:
                    change(a, k, v.replace(old, new))
    # Align the pool to four bytes. Insert the new offsets before the old
    # string data and append the new strings after it. Old indices stay valid.
    extra.extend(b"\0" * (-len(extra) % 4))
    split = 8 + 28 + count * 4
    result = (
        data[:split]
        + b"".join(P("<I", v) for v in offsets)
        + data[split:end]
        + extra
        + data[end:]
    )
    struct.pack_into("<I", result, 4, len(result))
    struct.pack_into(
        "<II", result, 12, end - 8 + len(result) - len(b), count + len(offsets)
    )
    struct.pack_into("<I", result, 28, 28 + 4 * (count + len(offsets)))
    # The two apps need distinct provider authorities and custom permissions.
    # Component class names must still resolve to the original Java classes.
    parsed, _, _ = parse(result)
    auth, permissions, classes = inventory(parsed)
    assert len(auth) == len(before[0]) == 12 and auth.isdisjoint(before[0])
    assert len(permissions) == len(before[1]) == 2 and permissions.isdisjoint(before[1])
    assert classes == before[2]
    assert all(
        not v.startswith(old + ".")
        for n, a in parsed
        for k, (v, _) in a.items()
        if k in ("authorities", "permission")
    )
    return bytes(result)


# Only two permission strings refer to the package in this classes.dex.
def dex(b):
    assert len(old) == len(new) and b.count(old.encode()) == 2
    for suffix in (".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION", ".permission.ngpush"):
        assert (old + suffix).encode() in b
    b = bytearray(b.replace(old.encode(), new.encode()))
    c, o = u("<II", b, 56)

    def word(i):
        a = u("<I", b, o + i * 4)[0]
        while b[a] > 127:
            a += 1
        return b[a + 1 : b.index(b"\0", a + 1)]

    # DEX string IDs must remain sorted. Only the two changed entries can
    # violate the ordering, so compare each with its immediate neighbors.
    hits = [i for i in range(c) if word(i).startswith(new.encode())]
    assert len(hits) == 2 and all(word(i - 1) < word(i) < word(i + 1) for i in hits)
    # Order matters here. The DEX Adler-32 covers the updated SHA-1 field.
    b[12:32] = hashlib.sha1(b[32:]).digest()
    struct.pack_into("<I", b, 8, zlib.adler32(b[12:]))
    return bytes(b)


def resources(b):
    tag = old.encode("utf-16le")
    assert b.count(tag) == 1
    off = b.index(tag)
    # Confirm a resource package header (type 0x0200, size 288, ID 0x7f)
    # before editing its fixed-width UTF-16 package name.
    assert u("<HH", b, off - 12) == (512, 288) and u("<I", b, off - 4)[0] == 127
    return b.replace(tag, new.encode("utf-16le"))


def run(*args):
    return subprocess.check_output(args).decode("utf8", errors="replace")


def build(src, out):
    if sha(src) != APK_SHA:
        raise ValueError("Unsupported input APK. Check README for SHA-256.")
    if out.exists() or out.with_suffix(".json").exists():
        raise FileExistsError(out)
    bt = Path(os.environ["ANDROID_HOME"]) / "build-tools/36.0.0"
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as td, ZipFile(src) as z:
        d = Path(td)
        # Only the native library changes frame timing. The other three edits
        # keep Android's package identity consistent for side-by-side installation.
        changes = {
            LIB: schedule(z.read(LIB)),
            "AndroidManifest.xml": manifest(z.read("AndroidManifest.xml")),
            "classes.dex": dex(z.read("classes.dex")),
            "resources.arsc": resources(z.read("resources.arsc")),
        }

        # Discard obsolete v1 signature entries. Repacking also leaves out the
        # original APK signing block. Sign the aligned output with your own key.
        def keep(n):
            return not re.fullmatch(
                r"META-INF/([^/]+\.(RSA|DSA|EC|SF)|MANIFEST\.MF)", n, re.I
            )

        with ZipFile(d / "base.apk", "w") as dst:
            for i in z.infolist():
                name = i.filename
                if not keep(name):
                    continue
                info = copy.copy(i)
                info.extra = b""
                dst.writestr(info, changes[name] if name in changes else z.read(i))
        run(bt / "zipalign.exe", "-P", "16", "4", d / "base.apk", d / "aligned.apk")
        aligned = d / "aligned.apk"
        run(bt / "zipalign.exe", "-c", "-P", "16", "4", aligned)
        badging = run(bt / "aapt2.exe", "dump", "badging", aligned)
        summary = [
            l
            for l in badging.splitlines()
            if l.startswith(
                ("package:", "application:", "launchable-activity:", "native-code:")
            )
        ]
        print(*summary, sep="\n")
        assert (
            "package: name='" + new + "'" in badging
            and "application: label='" + label + "'" in badging
            and "launchable-activity: name='com.netease.g85_en.Launcher'" in badging
        )
        # Check decompressed contents because ZIP alignment changes file offsets.
        # Every untouched payload must still match the input byte for byte.
        with ZipFile(aligned) as check:
            assert check.testzip() is None and set(
                filter(keep, check.namelist())
            ) == set(filter(keep, z.namelist()))
            for n in filter(keep, z.namelist()):
                assert check.read(n) == (changes[n] if n in changes else z.read(n)), n
        aligned.replace(out)
        report = dict(
            source_sha256=APK_SHA,
            lib_sha256=hashlib.sha256(changes[LIB]).hexdigest(),
            package=new,
            stock=old,
            sha256=sha(out),
            changed=list(changes),
            shared_authorities=0,
            shared_declared_permissions=0,
        )
        out.with_suffix(".json").write_text(json.dumps(report, indent=2))
        print(out, report)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(
        description="Build an unsigned APK from the supported stock APK."
    )
    cli.add_argument("apk", type=Path)
    cli.add_argument("--out", type=Path, default=Path("dist/EVE-FPS-unsigned.apk"))
    args = cli.parse_args()
    build(args.apk, args.out)
