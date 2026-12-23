import hashlib, io, os, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

# All instruction indices below refer to the exact ARM64 build identified
# by these hashes. Recheck the disassembly before supporting another build.
ROOT = Path(__file__).resolve().parent
LIB = "lib/arm64-v8a/libclient.so"
APK_SHA = "cad65a6c64ee33c63c363589899b95c10286a129d50f9801b86a3b0f9c999075"
SO_SHA = "84eb49a2453b6da75743d1f8f583125bcb1771a0f6541c27dfc20e095f1d99f5"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def schedule(raw):
    require(hashlib.sha256(raw).hexdigest() == SO_SHA, "Wrong ARM64 client")
    elf = ELFFile(io.BytesIO(raw))
    cpu = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    dyn = elf.get_section_by_name(".dynsym")
    tools = (
        Path(os.environ["ANDROID_HOME"])
        / "ndk/29.0.14206865/toolchains/llvm/prebuilt/windows-x86_64/bin"
    )
    changed = raw

    # Change frame scheduling only. Leave CppGame::Logic untouched.
    def method(name):
        (method_sym,) = dyn.get_symbol_by_name(name)
        # Branches use virtual addresses (av, fv). Byte replacements use file
        # offsets (ap, fp). ELF segments can map the two to different values.
        a = method_sym["st_value"]
        pos = next(elf.address_offsets(a))
        return a, pos, list(cpu.disasm(raw[pos : pos + method_sym["st_size"]], a))

    av, ap, outer = method("_ZN4neox7toolkit10AndroidApp7OnFrameEP11android_app")
    fv, fp, frame = method("_ZN4neox4game13GameFrameLoop7DoFrameEv")

    def expect(seq, i, op):
        require(seq[i].mnemonic + " " + seq[i].op_str == op, op)

    def dest(seq, i):
        return int(seq[i].op_str.split("#")[-1], 16)

    # Check the instructions that supply our operands and consume our result.
    # Each AArch64 instruction occupies four bytes, so index i is at base + 4*i.
    expect(outer, 173, "scvtf d0, w0")
    expect(outer, 176, "fdiv d0, d1, d0")
    expect(outer, 180, "fcvtzu x0, d0")
    expect(frame, 41, "ldr d9, [x19, #0x18]")
    expect(frame, 49, "fcmp d1, d9")
    expect(frame, 66, "str d0, [x19, #0x80]")
    require(
        dest(frame, 52) == fv + 65 * 4 and dest(frame, 60) == fv + 187 * 4,
        "Early path mismatch",
    )

    def block(base, offset, count, assembly, labels):
        # Link at the final address so PC-relative branches reach the original
        # code. Each label names a continuation in the existing function.
        # The replacement must fit its slot exactly to preserve later addresses.
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            asm = folder / "clock.s"
            asm.write_text(".text\n" + assembly)
            run(
                tools / "clang.exe",
                "--target=aarch64-linux-android24",
                "-c",
                asm,
                "-o",
                folder / "clock.o",
            )
            run(
                tools / "ld.lld.exe",
                "--no-relax",
                "--oformat=binary",
                f"-Ttext={base+offset*4:#x}",
                *[f"--defsym={k}={v:#x}" for k, v in labels.items()],
                folder / "clock.o",
                "-o",
                folder / "clock.bin",
            )
            data = (folder / "clock.bin").read_bytes()
        require(len(data) == count * 4, "Clock code size")
        return data, list(cpu.disasm(data, base + offset * 4))

    # Keep the stock target below 30. For 30+ omit the outer sleep.
    expect(outer, 177, "fcmp d8, d0")
    require(
        outer[178].mnemonic == "b.pl" and dest(outer, 178) == av + 182 * 4,
        "Unexpected sleep branch",
    )
    # w0 still holds the target FPS. Jumping to clock_update skips the wait
    # but keeps the existing clock update for the next iteration.
    pacing, o = block(
        av, 177, 2, "cmp w0, #30\nb.ge clock_update\n", dict(clock_update=av + 182 * 4)
    )
    expect(o, 0, "cmp w0, #0x1e")
    require(o[1].mnemonic == "b.ge" and dest(o, 1) == av + 182 * 4, "Outer wait")
    # DoFrame enters with d0 = now, d1 = elapsed and d9 = logic period.
    # The first branch reads the flags from the original fcmp at index 49.
    # If elapsed < period, keep the idle and sleep checks before rendering.
    #
    # When a step is due, now - (elapsed - period) advances the previous
    # deadline by one period. Carrying the overshoot avoids drift when the
    # display rate is not a multiple of the logic rate (e.g. 144 vs 30 Hz).
    # At 2.5 periods or more, fcsel keeps now to discard the backlog.
    # Either way, this pass runs at most one logic step.
    gate, g = block(
        fv,
        52,
        13,
        """
b.mi early
fmov d2, #2.5
fmul d2, d9, d2
fcmp d1, d2
fsub d1, d1, d9
fsub d1, d0, d1
fcsel d0, d1, d0, lt
b full_frame
early:
ldrb w8, [x19, #0xa1]
tbz w8, #0, idle_path
ldrb w8, [x19, #0x48]
tbz w8, #0, sleep_path
b display_only
""",
        dict(
            full_frame=fv + 65 * 4,
            idle_path=fv + 175 * 4,
            sleep_path=fv + 179 * 4,
            display_only=fv + 187 * 4,
        ),
    )
    # i is relative to the replacement. j is relative to DoFrame.
    # Verify the assembled branch destinations before editing the library.
    for i, j in [(0, 60), (7, 65), (9, 175), (11, 179), (12, 187)]:
        require(dest(g, i) == fv + j * 4, "Wrong branch")
    for base, i, data in [(fp, 52, gate), (ap, 177, pacing)]:
        off = base + i * 4
        changed = changed[:off] + data + changed[off + len(data) :]
    require(
        hashlib.sha256(changed).hexdigest()
        == "116953969d73e96f4905cbfca2750b6101fd0bc925ae2d9e57567b1086d73727",
        "Unexpected patched library hash",
    )
    return changed


def run(*args):
    subprocess.run(args, check=True, cwd=ROOT)
