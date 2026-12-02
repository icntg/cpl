"""identity.py - base32x encoding and the 12-byte ObjectId generator.

It is the Python counterpart of the C++ header ccl/cpp/utility/identity.hpp (namespace
cpl::identity) and of the Go module cgl/identity: base32x gives the same bytes in the three
languages, and the ObjectId has the same layout.

base32x
    The alphabet is 0-9 and A-Z without the four easily confused characters I, L, O and V
    (exactly 32 symbols). The four removed characters act as padding markers: they are not in
    the alphabet, so decoding is unambiguous.
        I = pad 1 bit, L = pad 2 bit, O = pad 3 bit, V = pad 4 bit
    - base32x_encode encodes from left to right (high bits aligned). A tail shorter than
      5 bits ends with a padding marker, and base32x_decode restores the input completely.
    - base32x_encode_for_id encodes from right to left (low bits aligned). The gap falls on
      the padding at the left. This gives a stable encoding for fixed-length ids: a 12-byte
      ObjectId becomes 20 characters. base32x_decode does not read this output, because it
      recognizes padding on the right only.

ObjectId
    12 bytes: | TIMESTAMP (4) | MACHINE (3) | PID (2) | COUNTER (3) |
    - TIMESTAMP: Unix seconds, big endian.
    - MACHINE: the first 3 bytes of the SHA256 of the host name (socket.gethostname). The MAC
      addresses of the network adapters are not read: it is not available on every system.
      Without a host name the bytes are random.
    - PID: big endian. In docker these are the first 2 bytes of the id of the container. The
      process is pid 1 in many containers, so the pid does not tell the containers of one host
      apart. Outside docker they are the process id, also when it is 1.
    - COUNTER: a process-wide counter that starts from system randomness, big endian.

A codec function raises Base32xError, which is a ValueError as well, when its input is at fault.
"""

from __future__ import annotations

import hashlib
import os
import re
import socket
import struct
import sys
import threading
import time

BASE32X_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTUWXYZ"
# Index + 1 is the number of padding bits that the marker stands for.
BASE32X_PADDING = "ILOV"
OBJECTID_SIZE = 12


# ===========================================================================
# Exception hierarchy
# ===========================================================================


class IdentityError(Exception):
    """Base class for the errors of this module."""


class Base32xError(IdentityError, ValueError):
    """A base32x function received input that it cannot work on."""


class Base32xNoDataError(Base32xError):
    """The input is empty."""


class Base32xInvalidCharacterError(Base32xError):
    """Decoding met a character that is neither in the alphabet nor a padding marker at the end."""


class Base32xPaddingMismatchError(Base32xError):
    """The input holds padding only, or the bits that are left after the padding do not make
    whole bytes."""


# ===========================================================================
# base32x
# ===========================================================================

# _decode_table maps the code of a character to its value in the alphabet, or to -1.
_decode_table = [-1] * 128
for _index, _char in enumerate(BASE32X_ALPHABET):
    _decode_table[ord(_char)] = _index
del _index, _char


def _as_bytes(data, name):
    """Returns data as bytes. A str is not accepted: the codec functions encode bytes, not text."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError("%s must be a bytes-like object, not %s" % (name, type(data).__name__))


def base32x_encode(data, with_padding=True) -> str:
    """Encodes bytes from left to right (high bits aligned).

    with_padding: when the bit length of data is not a multiple of 5, the output ends with one
    padding marker. The marker tells how many bits of the last character are padding.
    base32x_decode reads the output completely.
    Raises Base32xNoDataError when data is empty.
    """
    raw = _as_bytes(data, "data")
    if not raw:
        raise Base32xNoDataError("base32x_encode: data is empty")
    out = []
    acc = 0    # the bits that are not encoded yet; the lowest bit is the newest
    nbits = 0  # the number of those bits
    for byte in raw:
        acc = (acc << 8) | byte
        nbits += 8
        while nbits >= 5:
            nbits -= 5
            out.append(BASE32X_ALPHABET[(acc >> nbits) & 0x1F])
            acc &= (1 << nbits) - 1
    if nbits != 0:
        # A tail shorter than 5 bits: zero bits fill the rest of the character.
        out.append(BASE32X_ALPHABET[(acc << (5 - nbits)) & 0x1F])
        if with_padding:
            out.append(BASE32X_PADDING[4 - nbits])
    return "".join(out)


def base32x_encode_for_id(data, with_padding=False) -> str:
    """Encodes bytes from right to left (low bits aligned), for ids of a fixed length.

    The low-bit alignment makes the output of a fixed-length id equally long, and it puts the
    low bytes at the end of the encoding: when zero bytes are added at the high end of the id,
    the output keeps its common suffix.
    with_padding: when the bit length of data is not a multiple of 5, one padding marker stands
    at the head of the output. A 12-byte ObjectId (96 bits) needs no marker.
    base32x_decode does not read this output, because it recognizes padding on the right only.
    Raises Base32xNoDataError when data is empty.
    """
    raw = _as_bytes(data, "data")
    if not raw:
        raise Base32xNoDataError("base32x_encode_for_id: data is empty")
    out = []  # built from the right to the left; reversed at the end
    acc = 0
    nbits = 0
    for byte in reversed(raw):
        acc |= byte << nbits
        nbits += 8
        while nbits >= 5:
            out.append(BASE32X_ALPHABET[acc & 0x1F])
            acc >>= 5
            nbits -= 5
    if nbits != 0:
        # A head shorter than 5 bits: zero bits fill the rest of the character, on the left.
        out.append(BASE32X_ALPHABET[acc & 0x1F])
        if with_padding:
            out.append(BASE32X_PADDING[4 - nbits])
    out.reverse()
    return "".join(out)


def base32x_decode(text) -> bytes:
    """Decodes the output of base32x_encode, with or without its padding marker.

    text can be str, bytes or bytearray.
    Raises Base32xNoDataError when text is empty, Base32xInvalidCharacterError when a character
    is neither in the alphabet nor a padding marker at the end, and
    Base32xPaddingMismatchError when the padding bits do not complete whole bytes.
    """
    values = text if isinstance(text, str) else _as_bytes(text, "text")
    if not values:
        raise Base32xNoDataError("base32x_decode: text is empty")
    # The last character is a padding marker when it is one of I L O V: they are not in the
    # alphabet, so this is unambiguous.
    padding_bits = 0
    data = values
    last = values[-1]
    if isinstance(last, str):
        last = ord(last)
    if last < 128 and chr(last) in BASE32X_PADDING:
        padding_bits = BASE32X_PADDING.index(chr(last)) + 1
        data = values[:-1]
        if not data:
            raise Base32xPaddingMismatchError("base32x_decode: padding only")
    data_bits = len(data) * 5 - padding_bits
    if data_bits % 8 != 0:
        raise Base32xPaddingMismatchError(
            "base32x_decode: %d data bits are not whole bytes" % data_bits)
    out = bytearray()
    acc = 0
    nbits = 0
    for index, item in enumerate(data):
        code = ord(item) if isinstance(item, str) else item
        value = _decode_table[code] if code < 128 else -1
        if value < 0:
            raise Base32xInvalidCharacterError(
                "base32x_decode: invalid character %r at index %d" % (item, index))
        acc = (acc << 5) | value
        nbits += 5
        if nbits >= 8:
            nbits -= 8
            out.append((acc >> nbits) & 0xFF)
            acc &= (1 << nbits) - 1
    # The bits that are left are the padding bits. They are not checked, as in the C++ layer.
    return bytes(out)


# ===========================================================================
# ObjectId
# ===========================================================================


def _hash3(data: bytes) -> bytes:
    """Returns the first 3 bytes of the SHA256 of data (the host fingerprint)."""
    return hashlib.sha256(data).digest()[:3]


def _host_name() -> str:
    """Returns the host name of this machine, or "" when there is none."""
    try:
        return socket.gethostname()
    except (OSError, UnicodeError):
        return ""


# docker creates this file in every container that it starts.
_DOCKER_ENV_FILE = "/.dockerenv"
_MOUNT_INFO = "/proc/self/mountinfo"
_CGROUP = "/proc/self/cgroup"
# The mount table of a container is large: the mount of the root lists every directory of its layers.
_MAX_TEXT_BYTES = 256 * 1024

# The bind mounts of docker end with "<id>/hostname", "<id>/hosts" or "<id>/resolv.conf".
_DOCKER_ID_IN_MOUNTS = re.compile(r"([0-9a-f]{64})/(?:hostname|hosts|resolv\.conf)")
# The cgroup of the container is "/docker/<id>" (cgroup v1), or "docker-<id>.scope" (cgroup v2
# with the driver of systemd).
_DOCKER_ID_IN_CGROUP = re.compile(r"docker[-/]([0-9a-f]{64})")
# Docker names a container after the first 12 digits of its id.
_SHORT_ID = re.compile(r"[0-9a-f]{12}")


def _read_text(path: str, limit: int = _MAX_TEXT_BYTES) -> str:
    """Returns up to limit bytes of a text file, or "" when the file cannot be read."""
    try:
        with open(path, "r", encoding="ascii", errors="replace") as source:
            return source.read(limit)
    except OSError:
        return ""


def _docker_id_from(mount_info: str, cgroup: str, host: str, docker_env: bool) -> str:
    """Returns the id of the docker container that this process runs in, or "".

    Docker gives a container an id of 64 hex digits. The arguments are what the system says, and
    the id comes from the first of them that has it:
      1. mount_info (/proc/self/mountinfo): the bind mounts of docker end with "<id>/hostname",
         "<id>/hosts" or "<id>/resolv.conf". This works in every docker container.
      2. cgroup (/proc/self/cgroup): "/docker/<id>" (cgroup v1), or "docker-<id>.scope" (cgroup
         v2 with the driver of systemd). A container on cgroup v2 reads "0::/" here.
      3. host, when docker_env says that /.dockerenv exists and the host name is 12 hex digits.
         Docker names a container after the first 12 digits of its id, when the container gets
         no host name of its own.
    """
    match = _DOCKER_ID_IN_MOUNTS.search(mount_info)
    if match:
        return match.group(1)
    match = _DOCKER_ID_IN_CGROUP.search(cgroup)
    if match:
        return match.group(1)
    if docker_env and _SHORT_ID.fullmatch(host):
        return host
    return ""


def _docker_id() -> str:
    """Returns the id of the docker container that this process runs in, or "" (see
    _docker_id_from)."""
    if sys.platform != "linux":
        return ""
    return _docker_id_from(_read_text(_MOUNT_INFO), _read_text(_CGROUP), _host_name(),
                           os.path.exists(_DOCKER_ENV_FILE))


def _machine_fingerprint() -> bytes:
    """Returns the 3 bytes that tell one machine from another.

    They are the first 3 bytes of the SHA256 of the host name. The MAC addresses of the network
    adapters are not read: it is not available on every system. When there is no host name, the
    bytes are random.
    """
    host = os.fsencode(_host_name())
    if host:
        return _hash3(host)
    return os.urandom(3)


class _ObjectIDState:
    """The process-wide state of the ObjectId generator: the counter, the host fingerprint and
    the id of the docker container."""

    __slots__ = ("lock", "counter", "machine", "docker_id")

    def __init__(self):
        # The counter starts from system randomness, big endian. The first id gets (seed + 1) & 0xffffff.
        self.counter = struct.unpack(">I", os.urandom(4))[0]
        self.machine = _machine_fingerprint()
        self.docker_id = _docker_id()
        self.lock = threading.Lock()


_state = None
_state_lock = threading.Lock()


def _object_id_state() -> _ObjectIDState:
    """Returns the process-wide state. It is created on the first call."""
    global _state
    if _state is None:
        with _state_lock:
            if _state is None:
                _state = _ObjectIDState()
    return _state


def _object_id_pid(docker_id: str) -> int:
    """Returns the 2 bytes of the ObjectId that tell processes and containers apart.

    In docker they are the first 2 bytes of the id of the container. The process is pid 1 in
    many containers, so the pid does not tell the containers of one host apart.
    Outside docker they are the process id, also when it is 1. It is read on every call: a
    child that a fork created must not go on using the process id of its parent.
    """
    if len(docker_id) >= 12:
        return int(docker_id[:4], 16)
    return os.getpid() & 0xFFFF


def new_object_id() -> bytes:
    """Generates a 12-byte ObjectId (see the module docstring for the layout). Thread safe."""
    state = _object_id_state()
    with state.lock:
        state.counter = (state.counter + 1) & 0xFFFFFF
        counter = state.counter
    return (struct.pack(">I", int(time.time()) & 0xFFFFFFFF) + state.machine
            + struct.pack(">H", _object_id_pid(state.docker_id)) + counter.to_bytes(3, "big"))


def new_encoded_object_id() -> str:
    """Generates an ObjectId and returns it as 20 base32x characters, without padding."""
    return base32x_encode_for_id(new_object_id())
