"""cross_test.py - the cross-language test of identity: Python, Go and C++ on one machine.

It compares the three implementations of base32x and of the ObjectId generator on test inputs:

  - Python: this repository (identity/identity.py).
  - Go: the module identity of the cgl repository. The test builds test/go_peer/main.go with the
    go command, or it uses the program that --go-peer names.
  - C++: the ccl repository (cpp/utility/identity.hpp). The test builds cpp/test/identity_peer.cpp
    with a C and a C++ compiler (cc and c++, or cl of Visual Studio), or it uses the program that
    --cpp-peer names.

A language is skipped when its tool chain is not available and no program is named. --strict
makes a skip fail the test.

Each program prints lines of this form, and the test computes the same lines with Python:

  docker <the id of the docker container that the program runs in, or ->
  machine <6 hex digits: the host fingerprint>
  pid <the process id of the program>
  gen <24 hex digits: one generated ObjectId>
  genenc <the ObjectId of the gen line, as 20 base32x characters>
  b32 <index> <encode> <encode without padding> <encode_for_id> <encode_for_id with padding>
  bad <index> <ok, nodata, character or padding: the result of decoding the input>
      [<the decoded bytes as hex, when the result is ok>]

The b32 lines and the bad lines must agree, and the ObjectId of each peer must have the layout of
the C++ header. The machine line holds the fingerprint of the host name. A difference of the
fingerprints is reported, but it does not fail the test: the three implementations do not have to
agree on it.

The programs are built into test/bin next to this file.

Usage: python cross_test.py [--go GO] [--go-peer EXE] [--cc CC] [--cxx CXX] [--cpp-peer EXE]
                            [--ccl-dir DIR] [--cgl-dir DIR] [--out-dir DIR] [--strict]
"""

import argparse
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__))  # abspath, not resolve: on a mapped drive resolve gives a
# UNC path, and cl reads an argument that starts with a backslash as an option.
MODULE_ROOT = HERE.parents[1]  # identity/ (where identity.py lives)
TEST_ROOT = HERE.parent  # identity/test/
# The C++ implementation is in the ccl repository, and the Go module is in the cgl repository.
# --ccl-dir and --cgl-dir name them; IDENTITY_CCL_DIR and IDENTITY_CGL_DIR override the default,
# which is the sibling checkout of each repository.
REPOSITORIES = HERE.parents[3]  # the directory that holds ccl, cgl and cpl
DEFAULT_CCL_DIR = Path(os.environ.get("IDENTITY_CCL_DIR") or REPOSITORIES / "ccl")
DEFAULT_CGL_DIR = Path(os.environ.get("IDENTITY_CGL_DIR") or REPOSITORIES / "cgl" / "identity")

if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

import identity  # noqa: E402

IS_WINDOWS = os.name == "nt"


class Skip(Exception):
    """A language cannot take part in the test: its tool chain is not available."""


def test_inputs():
    """The inputs of the "b32" lines: A (32 inputs), B (16), zeros (8) and 0xff (8).

    The three peers hold the same inputs, so the test does not pass data between them.
    """
    inputs = []
    for count, factor, add in ((32, 31, 11), (16, 131, 7), (8, 0, 0x00), (8, 0, 0xFF)):
        for n in range(1, count + 1):
            inputs.append(bytes((i * factor + add) & 0xFF for i in range(n)))
    return inputs


# The inputs of the "bad" lines: the result of decoding each of them. The inputs are bytes.
BAD_INPUTS = [
    b"",  # nodata
    b"I",  # padding: padding only
    b"0I0",  # padding: 15 data bits
    b"I0ZW0ZW0",  # character: I is not in the alphabet
    b"zw",  # padding: 10 data bits
    b"1C",  # padding: 10 data bits
    b"\xff",  # padding: 5 data bits
    b"1CL1CL",  # padding: the marker at the end leaves 23 data bits
    b"02SA",  # padding: the output of encode_for_id has its gap on the left
    b"L0B",  # padding: 15 data bits
    b"1cl",  # padding: 15 data bits
    b"1CN0\xffT1C",  # character: a byte above 127
    b"I0",  # padding: 10 data bits
    b"z0ZW0ZW0",  # character: lower case
    b"\xff0ZW0ZW0",  # character: a byte above 127
    b"\xc3\xa90ZW0ZW0",  # padding: 9 bytes are 45 data bits
    b"1CN4JT47",  # ok
    b"1CN4JT47MRL",  # ok
]


def decode_kind(text):
    """Returns the result of a decode as the peers name it, with the decoded bytes when it is ok."""
    try:
        out = identity.base32x_decode(text)
    except identity.Base32xNoDataError:
        return "nodata", b""
    except identity.Base32xInvalidCharacterError:
        return "character", b""
    except identity.Base32xPaddingMismatchError:
        return "padding", b""
    return "ok", out


def python_lines():
    """The lines of the Python implementation, as a dict: the key -> the list of its values."""
    raw = identity.new_object_id()
    lines = {
        "docker": [identity._docker_id() or "-"],
        "machine": [raw[4:7].hex()],
        "pid": ["%d" % os.getpid()],
        "gen": [raw.hex()],
        "genenc": [identity.base32x_encode_for_id(raw)],
        "b32": [],
        "bad": [],
    }
    for index, data in enumerate(test_inputs()):
        lines["b32"].append("%d %s %s %s %s" % (
            index,
            identity.base32x_encode(data),
            identity.base32x_encode(data, with_padding=False),
            identity.base32x_encode_for_id(data),
            identity.base32x_encode_for_id(data, with_padding=True),
        ))
    for index, text in enumerate(BAD_INPUTS):
        result, out = decode_kind(text)
        lines["bad"].append("%d %s%s" % (index, result, " " + out.hex() if result == "ok" else ""))
    return lines


def on_path(program):
    """Returns the full path of a program that is named without a directory.

    On Windows CreateProcess looks into the directory of python.exe before it looks into the PATH,
    so a bare name can start another program than the one of the PATH.
    """
    return shutil.which(str(program)) or str(program)


def run(command, cwd):
    """Runs a command, and raises RuntimeError with its output when it fails."""
    command = [on_path(command[0])] + [str(part) for part in command[1:]]
    completed = subprocess.run(command, cwd=str(cwd), capture_output=True, text=True)
    if completed.returncode != 0:
        raise RuntimeError("%s exited with %d\n%s%s" % (
            Path(str(command[0])).name, completed.returncode, completed.stdout, completed.stderr))
    return completed


def build_go_peer(go_exe, cgl_dir, out_dir):
    """Builds the Go peer of the cgl repository. go_dir is the root of the module identity."""
    if not (cgl_dir / "test" / "go_peer" / "main.go").is_file():
        raise RuntimeError("the Go peer is not in %s: is --cgl-dir the identity directory of cgl?" % cgl_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    exe = out_dir / ("go_peer.exe" if IS_WINDOWS else "go_peer")
    # The package is built from the root of its module, so that the import "identity" resolves.
    run([go_exe, "build", "-o", exe, "./test/go_peer"], cwd=cgl_dir)
    return exe


def find_cpp_compilers(cc_arg, cxx_arg):
    """Returns the C compiler, the C++ compiler, and whether they are cl of Visual Studio."""
    if cxx_arg:
        return cc_arg or cxx_arg, cxx_arg, Path(cxx_arg).name.lower().startswith("cl")
    cl = shutil.which("cl")
    if cl:
        return cc_arg or cl, cl, True
    cc = cc_arg or shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    cxx = shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")
    if cc is None or cxx is None:
        raise Skip("no C and C++ compiler was found (cc and c++, or cl), and --cpp-peer is not given")
    return cc, cxx, False


def build_cpp_peer(cc, cxx, msvc, ccl_dir, out_dir):
    """Builds the C++ peer of the ccl repository together with ccl.c, the entry of the C layer."""
    source = ccl_dir / "cpp" / "test" / "identity_peer.cpp"
    entry = ccl_dir / "c" / "ccl.c"
    if not source.is_file() or not entry.is_file():
        raise RuntimeError("the C++ peer is not in %s: is --ccl-dir the root of ccl?" % ccl_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    exe = out_dir / ("identity_peer.exe" if IS_WINDOWS else "identity_peer")
    # The working directory is the output directory, so that the compiler puts its files there.
    if msvc:
        # cl needs the environment of Visual Studio (vcvarsall), where it is on PATH.
        # /TP is not used: it would make cl compile the object file as a C++ source as well.
        obj = out_dir / "ccl.obj"
        run([cc, "/nologo", "/TC", "/utf-8", "/D_CRT_SECURE_NO_WARNINGS", "/I", ccl_dir / "c",
             "/c", entry, "/Fo:" + str(obj)], cwd=out_dir)
        run([cxx, "/nologo", "/EHsc", "/utf-8", "/D_CRT_SECURE_NO_WARNINGS",
             "/I", ccl_dir / "cpp", "/I", ccl_dir, source, obj, "/Fe:" + str(exe),
             "/link", "advapi32.lib"], cwd=out_dir)
    else:
        obj = out_dir / "ccl.o"
        # gnu11, not c11: naion.h calls syscall(), which the strict ISO mode does not declare. This
        # is the mode of the CMake build of ccl.
        run([cc, "-std=gnu11", "-I", ccl_dir / "c", "-c", entry, "-o", obj], cwd=out_dir)
        # cJSON needs the math library; the mutex needs the thread library. naion needs advapi32.
        libraries = ["-ladvapi32"] if IS_WINDOWS else ["-lm", "-pthread"]
        run([cxx, "-std=c++11", "-I", ccl_dir / "cpp", "-I", ccl_dir, source, obj, "-o", exe] + libraries,
            cwd=out_dir)
    # The object file of the C layer is an intermediate file: only the program stays.
    obj.unlink()
    return exe


def read_peer(exe, out_dir):
    """Runs a peer, and returns its lines as a dict: the key -> the list of its values."""
    completed = run([exe], cwd=out_dir)
    lines = {}
    for line in completed.stdout.splitlines():
        parts = line.split(" ", 1)
        lines.setdefault(parts[0], []).append(parts[1] if len(parts) > 1 else "")
    return lines


def check_object_id(lines, where):
    """Checks the ObjectId of a peer: its layout, and its encoding as Python computes it."""
    raw = bytes.fromhex(lines["gen"][0])
    encoded = lines["genenc"][0]
    pid = int(lines["pid"][0])
    if len(raw) != 12:
        raise RuntimeError("%s: the ObjectId has %d bytes" % (where, len(raw)))
    # | TIMESTAMP (4) | MACHINE (3) | PID (2) | COUNTER (3) |
    timestamp = struct.unpack(">I", raw[:4])[0]
    now = int(time.time())
    if not now - 300 <= timestamp <= now + 300:
        raise RuntimeError("%s: the timestamp of the ObjectId is %d, the time is %d" % (where, timestamp, now))
    if raw[4:7].hex() != lines["machine"][0]:
        raise RuntimeError("%s: the ObjectId carries %s, the machine line says %s" % (where, raw[4:7].hex(), lines["machine"][0]))
    # The pid field: in docker the first 2 bytes of the id of the container, else the process id.
    docker = lines.get("docker", ["-"])[0]
    if docker != "-":
        expect = bytes.fromhex(docker[:4])
        source = "the id of the docker container " + docker
    else:
        expect = struct.pack(">H", pid & 0xFFFF)
        source = "the process id %d" % pid
    if raw[7:9] != expect:
        raise RuntimeError("%s: the pid field of the ObjectId holds %s, expected %s (%s)" % (
            where, raw[7:9].hex(), expect.hex(), source))
    if identity.base32x_encode_for_id(raw) != encoded:
        raise RuntimeError("%s: the id %s is encoded as %s, Python encodes it as %s" % (
            where, raw.hex(), encoded, identity.base32x_encode_for_id(raw)))


def compare(where, peer, python):
    """Compares the lines of a peer with the lines of Python. Returns the number of differences."""
    differences = 0
    for key in ("b32", "bad"):
        expected = python[key]
        got = peer.get(key, [])
        if len(got) != len(expected):
            print("[X] %s: %d %s lines, Python has %d" % (where, len(got), key, len(expected)))
            differences += 1
            continue
        for index, (want, have) in enumerate(zip(expected, got)):
            if want != have:
                differences += 1
                if differences <= 10:
                    print("[X] %s: %s line %d is \"%s\", Python has \"%s\"" % (where, key, index, have, want))
    # The fingerprint of the host name: a difference is reported, but it is not a failure.
    if "machine" in peer and peer["machine"] != python["machine"]:
        print("note:   %s: the host fingerprint is %s, Python has %s" % (
            where, peer["machine"][0], python["machine"][0]))
    return differences


def main():
    parser = argparse.ArgumentParser(
        description="The cross-language test of identity: Python, Go and C++ on one machine.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--go", help="the go command (default: go on PATH)")
    parser.add_argument("--go-peer", help="use this Go peer instead of building one")
    parser.add_argument("--cc", help="the C compiler for the C layer (default: cc, or cl)")
    parser.add_argument("--cxx", help="the C++ compiler for the peer (default: c++, or cl)")
    parser.add_argument("--cpp-peer", help="use this C++ peer instead of building one")
    parser.add_argument("--ccl-dir", type=Path, default=DEFAULT_CCL_DIR, help="the root of ccl")
    parser.add_argument("--cgl-dir", type=Path, default=DEFAULT_CGL_DIR, help="the identity directory of cgl")
    parser.add_argument("--out-dir", type=Path, default=TEST_ROOT / "bin", help="where the peers are built")
    parser.add_argument("--strict", action="store_true", help="a skipped language fails the test")
    args = parser.parse_args()

    # A peer that is given with --go-peer or --cpp-peer runs in the output directory.
    args.out_dir.mkdir(parents=True, exist_ok=True)
    python = python_lines()
    print("python: machine %s, pid %s, %d b32 lines, %d bad lines" % (
        python["machine"][0], python["pid"][0], len(python["b32"]), len(python["bad"])))

    failures = 0
    skipped = 0

    # Go
    try:
        if args.go_peer:
            go_peer = Path(args.go_peer)
        else:
            go_exe = args.go or shutil.which("go")
            if go_exe is None:
                raise Skip("go is not on PATH, and --go-peer is not given")
            go_peer = build_go_peer(go_exe, args.cgl_dir, args.out_dir)
        lines = read_peer(go_peer, args.out_dir)
        check_object_id(lines, "Go")
        differences = compare("Go", lines, python)
        failures += differences
        print("go:     machine %s, pid %s, %s" % (
            lines["machine"][0], lines["pid"][0], "OK, it agrees with Python" if differences == 0 else "%d differences" % differences))
    except Skip as skip:
        skipped += 1
        print("go:     SKIP: %s" % skip)
    except (RuntimeError, OSError, KeyError, ValueError) as error:
        failures += 1
        print("go:     [X] %s" % error)

    # C++
    try:
        if args.cpp_peer:
            cpp_peer = Path(args.cpp_peer)
        else:
            cc, cxx, msvc = find_cpp_compilers(args.cc, args.cxx)
            cpp_peer = build_cpp_peer(cc, cxx, msvc, args.ccl_dir, args.out_dir)
        lines = read_peer(cpp_peer, args.out_dir)
        check_object_id(lines, "C++")
        differences = compare("C++", lines, python)
        failures += differences
        print("c++:    machine %s, pid %s, %s" % (
            lines["machine"][0], lines["pid"][0], "OK, it agrees with Python" if differences == 0 else "%d differences" % differences))
    except Skip as skip:
        skipped += 1
        print("c++:    SKIP: %s" % skip)
    except (RuntimeError, OSError, KeyError, ValueError) as error:
        failures += 1
        print("c++:    [X] %s" % error)

    if args.strict and skipped:
        failures += skipped
    print("%s: %d failure(s), %d language(s) skipped" % ("FAILED" if failures else "PASSED", failures, skipped))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
