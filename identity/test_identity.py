"""test_identity.py - tests of identity.py (unittest, no pytest dependency).

The fixed vectors are the ones of the C++ tests (ccl/cpp/test/test_identity.cpp), so that the
three implementations are cross-checked byte for byte.

Run from the directory that holds identity.py: python test_identity.py
"""

import hashlib
import os
import socket
import struct
import sys
import threading
import time
import unittest
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parent  # identity/ (where identity.py lives)
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

import identity  # noqa: E402
from identity import Base32xInvalidCharacterError, Base32xNoDataError, Base32xPaddingMismatchError  # noqa: E402


def sample_a(n):
    """Deterministic input A: byte[i] = (i * 31 + 11) & 0xff, the input of the fixed vectors."""
    return bytes((i * 31 + 11) & 0xFF for i in range(n))


def sample_b(n):
    """Deterministic input B: byte[i] = (i * 7 + 3) & 0xff."""
    return bytes((i * 7 + 3) & 0xFF for i in range(n))


def sample_c(n):
    """Deterministic input C: byte[i] = (i * 131 + 7) & 0xff."""
    return bytes((i * 131 + 7) & 0xFF for i in range(n))


def big_endian(data):
    return int.from_bytes(data, "big")


# hex, encode (with padding), encode (without padding), encode_for_id, encode_for_id (with padding)
VECTORS = [
    ("0b", "1CL", "1C", "0B", "L0B"),
    ("0b2a", "1CN0V", "1CN0", "02SA", "V02SA"),
    ("0b2a49", "1CN4JI", "1CN4J", "0PAJ9", "I0PAJ9"),
    ("0b2a4968", "1CN4JT0O", "1CN4JT0", "05JMJB8", "O05JMJB8"),
    ("0b2a496887", "1CN4JT47", "1CN4JT47", "1CN4JT47", "1CN4JT47"),  # 40-bit aligned
    ("0b2a496887a6", "1CN4JT47MRL", "1CN4JT47MR", "0B594PH1X6", "L0B594PH1X6"),
    ("0b2a496887a6c5", "1CN4JT47MU2GV", "1CN4JT47MU2G", "02SA95M8F9P5", "V02SA95M8F9P5"),
    ("0b2a496887a6c5e4032241", "1CN4JT47MU2Y80S284L", "1CN4JT47MU2Y80S284",
     "0B594PH1X6RQJ068J1", "L0B594PH1X6RQJ068J1"),
    ("0b2a496887a6c5e403224160", "1CN4JT47MU2Y80S285G0V", "1CN4JT47MU2Y80S285G0",
     "02SA95M8F9P5WG1J4GB0", "V02SA95M8F9P5WG1J4GB0"),
]

# ObjectId shaped inputs (12 bytes = 96 bits, a multiple of 5): no padding marker.
ID_VECTORS = [
    ("5bbab4cf01d18529383f71b1", "0PXTPK7G3MC554W3YWDH"),
    ("5bbab4cf01d18529383f71b2", "0PXTPK7G3MC554W3YWDJ"),
    ("5bbab4cf01d18529383f71c1", "0PXTPK7G3MC554W3YWE1"),
]


class TestBase32xVectors(unittest.TestCase):
    def test_known_vectors(self):
        for hex_in, enc, enc_no_pad, for_id, for_id_pad in VECTORS:
            raw = bytes.fromhex(hex_in)
            self.assertEqual(identity.base32x_encode(raw), enc, hex_in)
            self.assertEqual(identity.base32x_encode(raw, with_padding=False), enc_no_pad, hex_in)
            self.assertEqual(identity.base32x_encode_for_id(raw), for_id, hex_in)
            self.assertEqual(identity.base32x_encode_for_id(raw, with_padding=True), for_id_pad, hex_in)
            # The output of encode is restored completely.
            self.assertEqual(identity.base32x_decode(enc), raw, hex_in)

    def test_objectid_shaped_vectors(self):
        for hex_in, for_id in ID_VECTORS:
            self.assertEqual(identity.base32x_encode_for_id(bytes.fromhex(hex_in)), for_id, hex_in)

    def test_empty_input_raises(self):
        for fn in (identity.base32x_encode, identity.base32x_encode_for_id):
            with self.assertRaises(Base32xNoDataError):
                fn(b"")
            with self.assertRaises(Base32xNoDataError):
                fn(bytearray())
        with self.assertRaises(Base32xNoDataError):
            identity.base32x_decode("")
        with self.assertRaises(Base32xNoDataError):
            identity.base32x_decode(b"")

    def test_text_is_not_encoded(self):
        # The codec functions encode bytes. A str raises TypeError; it is not encoded as UTF-8.
        for fn in (identity.base32x_encode, identity.base32x_encode_for_id):
            with self.assertRaises(TypeError):
                fn("abc")
        with self.assertRaises(TypeError):
            identity.base32x_encode(123)

    def test_bytes_like_inputs(self):
        self.assertEqual(identity.base32x_encode(bytearray(b"\x0b\x2a")), "1CN0V")
        self.assertEqual(identity.base32x_encode(memoryview(b"\x0b\x2a")), "1CN0V")
        # decode reads str, bytes and bytearray.
        self.assertEqual(identity.base32x_decode(b"1CN0V"), b"\x0b\x2a")
        self.assertEqual(identity.base32x_decode(bytearray(b"1CN0V")), b"\x0b\x2a")
        self.assertIs(type(identity.base32x_decode("1CN0V")), bytes)


class TestBase32xProperties(unittest.TestCase):
    def test_round_trip_across_lengths(self):
        for sample in (sample_a, sample_b, sample_c):
            for n in range(1, 65):
                raw = sample(n)
                enc = identity.base32x_encode(raw)
                # Data characters ceil(n * 8 / 5), and one padding marker when not aligned to 5 bits.
                expect = (n * 8 + 4) // 5 + (0 if n * 8 % 5 == 0 else 1)
                self.assertEqual(len(enc), expect, (sample.__name__, n))
                self.assertEqual(identity.base32x_decode(enc), raw)
                # encode_for_id has the same number of data characters. Its padding marker, when
                # there is one, stands at the head.
                for_id = identity.base32x_encode_for_id(raw)
                self.assertEqual(len(for_id), (n * 8 + 4) // 5)
                padded = identity.base32x_encode_for_id(raw, with_padding=True)
                self.assertEqual(len(padded), expect)
                self.assertEqual(padded if n * 8 % 5 == 0 else padded[1:], for_id)

    def test_aligned_input(self):
        # When the bit length is a multiple of 5, both directions give the same output without padding.
        for n in (5, 10, 15, 20, 25):
            raw = sample_b(n)
            enc = identity.base32x_encode(raw, with_padding=False)
            for_id = identity.base32x_encode_for_id(raw)
            self.assertEqual(enc, for_id)
            # Aligned input needs no marker, also not at the head of the output of encode_for_id.
            self.assertEqual(identity.base32x_encode_for_id(raw, with_padding=True), for_id)
            self.assertEqual(identity.base32x_decode(enc), raw)

    def test_encode_for_id_keeps_common_suffix(self):
        base = identity.base32x_encode_for_id(bytes.fromhex("5bbab4cf01d18529383f71b1"))
        # Zero bytes at the high end (the low nibble of the first byte is 0) keep the common suffix.
        for prefix in (0xA0, 0x00, 0x10):
            raw = bytes([prefix]) + bytes.fromhex("5bbab4cf01d18529383f71b1")
            enc = identity.base32x_encode_for_id(raw)
            self.assertEqual(len(enc), len(base) + 1)
            self.assertEqual(enc[1:], base)

    def test_padding_marker_tells_the_bits(self):
        # 1 byte = 8 bits: 2 characters hold 10 bits, so 2 bits are padding: L.
        # 2 bytes = 16 bits: 4 characters hold 20 bits, so 4 bits are padding: V.
        # 3 bytes = 24 bits: 5 characters hold 25 bits, so 1 bit is padding: I.
        # 4 bytes = 32 bits: 7 characters hold 35 bits, so 3 bits are padding: O.
        for n, marker in ((1, "L"), (2, "V"), (3, "I"), (4, "O")):
            self.assertEqual(identity.base32x_encode(b"\x00" * n)[-1], marker)
            self.assertEqual(identity.base32x_encode_for_id(b"\x00" * n, with_padding=True)[0],
                             marker)
        # The marker of encode stands at the end, the one of encode_for_id at the head.
        self.assertEqual(identity.base32x_encode(b"\x00"), "00L")
        self.assertEqual(identity.base32x_encode_for_id(b"\x00", with_padding=True), "L00")

    def test_alphabet_excludes_i_l_o_v(self):
        for sample in (sample_a, sample_c):
            for n in range(1, 17):
                raw = sample(n)
                for text in (identity.base32x_encode(raw, with_padding=False),
                             identity.base32x_encode_for_id(raw)):
                    for bad in "ILOV":
                        self.assertNotIn(bad, text)

    def test_decode_rejects_invalid_input(self):
        # Padding only / a length that is not whole bytes.
        for text in (b"I", b"1C", b"0I0", b"I0ZW", b"zw", b"\xff", b"1cl", b"I0"):
            with self.assertRaises(Base32xPaddingMismatchError):
                identity.base32x_decode(text)
        # The output of encode_for_id (the gap is on the left) cannot be decoded.
        for text in ("1CL1CL", "02SA", "L0B"):
            with self.assertRaises(Base32xPaddingMismatchError):
                identity.base32x_decode(text)
        # Invalid character in the middle (I is not in the alphabet) / lower case / a byte above
        # 127. Each input holds 8 bytes (40 bits), so its data bits are whole bytes and the
        # characters are checked. The check of the length comes first, as in the C++ layer.
        for text in (b"I0ZW0ZW0", b"z0ZW0ZW0", b"1CN0\xffT1C", b"\xff0ZW0ZW0"):
            with self.assertRaises(Base32xInvalidCharacterError):
                identity.base32x_decode(text)
        # 9 bytes are 45 bits: a character of 2 bytes makes the length fail first.
        with self.assertRaises(Base32xPaddingMismatchError):
            identity.base32x_decode(b"\xc3\xa90ZW0ZW0")
        # A str counts characters: the same input as str holds 8 characters.
        with self.assertRaises(Base32xInvalidCharacterError):
            identity.base32x_decode("\u00e90ZW0ZW0")

    def test_decode_reads_output_without_marker(self):
        # A padding marker is not needed when the data bits are whole bytes, as in the C++ layer.
        # Without the marker only 8 characters (40 bits) make whole bytes.
        self.assertEqual(identity.base32x_decode("1CN4JT47"), bytes.fromhex("0b2a496887"))
        self.assertEqual(identity.base32x_decode("1CN4JT47MRL"), bytes.fromhex("0b2a496887a6"))

    def test_errors_are_value_errors(self):
        # A caller can catch every codec error with ValueError.
        self.assertTrue(issubclass(Base32xNoDataError, ValueError))
        self.assertTrue(issubclass(Base32xInvalidCharacterError, ValueError))
        self.assertTrue(issubclass(Base32xPaddingMismatchError, ValueError))


class TestObjectId(unittest.TestCase):
    def test_layout(self):
        now = int(time.time())
        id0 = identity.new_object_id()
        id1 = identity.new_object_id()
        self.assertIs(type(id0), bytes)
        self.assertEqual(len(id0), 12)
        self.assertEqual(len(id1), 12)
        # | TIMESTAMP (4) | MACHINE (3) | PID (2) | COUNTER (3) |
        self.assertGreaterEqual(big_endian(id0[0:4]), now - 300)
        self.assertLessEqual(big_endian(id0[0:4]), now + 300)
        # The same machine and the same process: the machine and the pid fields agree.
        self.assertEqual(id0[4:7], id1[4:7])
        self.assertEqual(id0[7:9], id1[7:9])
        # In docker the field holds the first 2 bytes of the id of the container, else the pid.
        docker_id = identity._object_id_state().docker_id
        if docker_id:
            self.assertEqual(id0[7:9], bytes.fromhex(docker_id[:4]))
        else:
            self.assertEqual(id0[7:9], struct.pack(">H", os.getpid() & 0xFFFF))
        # The counter increases by 1.
        self.assertEqual(big_endian(id1[9:12]), (big_endian(id0[9:12]) + 1) & 0xFFFFFF)

    def test_uniqueness(self):
        ids = {identity.new_object_id() for _ in range(10000)}
        self.assertEqual(len(ids), 10000)

    def test_thread_safety(self):
        ids = set()
        lock = threading.Lock()

        def worker():
            local = [identity.new_object_id() for _ in range(2500)]
            with lock:
                ids.update(local)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(ids), 10000)

    def test_encoded(self):
        s0 = identity.new_encoded_object_id()
        s1 = identity.new_encoded_object_id()
        self.assertIs(type(s0), str)
        # A 12-byte id (96 bits) is 20 characters; it needs no padding marker.
        self.assertEqual(len(s0), 20)
        self.assertEqual(len(s1), 20)
        self.assertNotEqual(s0, s1)
        for ch in s0 + s1:
            self.assertIn(ch, identity.BASE32X_ALPHABET)
        # 20 characters hold 100 bits without a marker: decode rejects them, as in the C++ layer.
        with self.assertRaises(Base32xPaddingMismatchError):
            identity.base32x_decode(s0)

    def test_constants(self):
        self.assertEqual(len(identity.BASE32X_ALPHABET), 32)
        self.assertEqual(len(set(identity.BASE32X_ALPHABET)), 32)
        self.assertEqual(identity.BASE32X_PADDING, "ILOV")
        self.assertEqual(identity.OBJECTID_SIZE, 12)
        for bad in identity.BASE32X_PADDING:
            self.assertNotIn(bad, identity.BASE32X_ALPHABET)


class TestMachineFingerprint(unittest.TestCase):
    def test_fingerprint_is_the_hash_of_the_host_name(self):
        # The fingerprint is the first 3 bytes of the SHA256 of the host name.
        host = os.fsencode(socket.gethostname())
        expect = hashlib.sha256(host).digest()[:3]
        self.assertEqual(len(expect), 3)
        first = identity._machine_fingerprint()
        self.assertEqual(first, expect)
        self.assertEqual(identity._machine_fingerprint(), expect)
        # The generator uses the same fingerprint.
        self.assertEqual(identity._object_id_state().machine, expect)
        self.assertEqual(identity.new_object_id()[4:7], expect)


CONTAINER_ID = "dffef50fb02c9a55e8d5fcc1294ab230fc8f22c7ea56d7dc8e333307049b03b5"
OTHER_ID = "769089573cc9193d8a5865a184908129a72652b630441ad0f774f56540ad8960"

# The mount table of a container. docker keeps its data in /var/lib/docker here; the last line is
# the same on a host that keeps them on a disk of their own.
MOUNT_INFO = "\n".join([
    "32 30 0:28 / / rw,relatime shared:1 - overlay overlay rw,relatime,lowerdir=/var/lib/docker/overlay2/l/merged,upperdir=/var/lib/docker/overlay2/4c1d0f/diff",
    "213 32 8:1 /var/lib/docker/containers/" + CONTAINER_ID + "/hostname /etc/hostname rw,relatime - ext4 /dev/sda1 rw",
    "214 32 8:1 /var/lib/docker/containers/" + CONTAINER_ID + "/hosts /etc/hosts rw,relatime - ext4 /dev/sda1 rw",
    "215 32 8:1 /docker/containers/" + CONTAINER_ID + "/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/sdb1 rw",
    "216 32 0:29 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw",
]) + "\n"


class TestDockerId(unittest.TestCase):
    def test_in_the_mount_table(self):
        self.assertEqual(identity._DOCKER_ID_IN_MOUNTS.search(MOUNT_INFO).group(1), CONTAINER_ID)
        # Only "/hosts" is there: the other files are not mounted.
        text = "1 0 8:1 /var/lib/docker/containers/" + OTHER_ID + "/hosts /etc/hosts rw - ext4 /dev/sda1 rw\n"
        self.assertEqual(identity._DOCKER_ID_IN_MOUNTS.search(text).group(1), OTHER_ID)
        # A short id does not count, and a run of more than 64 digits gives its last 64.
        self.assertIsNone(identity._DOCKER_ID_IN_MOUNTS.search("aa/hosts"))
        long_run = "0123456789abcdef" * 5  # 80 digits; the last 64 are the id
        self.assertEqual(identity._DOCKER_ID_IN_MOUNTS.search(long_run + "/hostname").group(1), long_run[16:])
        self.assertIsNone(identity._DOCKER_ID_IN_MOUNTS.search(""))

    def test_in_the_cgroup(self):
        # cgroup v1: every controller has a line.
        v1 = "12:pids:/docker/" + CONTAINER_ID + "\n11:memory:/docker/" + CONTAINER_ID + "\n10:cpu,cpuacct:/cpu,cpuacct/\n"
        self.assertEqual(identity._DOCKER_ID_IN_CGROUP.search(v1).group(1), CONTAINER_ID)
        # cgroup v2 with the driver of systemd.
        v2 = "0::/system.slice/docker-" + OTHER_ID + ".scope\n"
        self.assertEqual(identity._DOCKER_ID_IN_CGROUP.search(v2).group(1), OTHER_ID)
        # cgroup v2 in a container with its own cgroup namespace, which is the default: no id.
        self.assertIsNone(identity._DOCKER_ID_IN_CGROUP.search("0::/\n"))
        # Another runtime is not docker.
        self.assertIsNone(identity._DOCKER_ID_IN_CGROUP.search("0::/system.slice/cri-containerd-" + OTHER_ID + ".scope\n"))

    def test_the_order_of_the_sources(self):
        # 1. The mount table, 2. the cgroup, 3. the host name.
        self.assertEqual(identity._docker_id_from(MOUNT_INFO, "0::/\n", "my-container", True), CONTAINER_ID)
        cgroup_v2 = "0::/system.slice/docker-" + OTHER_ID + ".scope\n"
        self.assertEqual(identity._docker_id_from("", cgroup_v2, "my-container", True), OTHER_ID)
        # The mount table comes first.
        self.assertEqual(identity._docker_id_from(MOUNT_INFO, cgroup_v2, CONTAINER_ID[:12], True), CONTAINER_ID)
        # The host name: only in docker, and only when it is the short id.
        self.assertEqual(identity._docker_id_from("", "0::/\n", CONTAINER_ID[:12], True), CONTAINER_ID[:12])
        self.assertEqual(identity._docker_id_from("", "0::/\n", CONTAINER_ID[:12], False), "")
        self.assertEqual(identity._docker_id_from("", "0::/\n", "my-container", True), "")
        self.assertEqual(identity._docker_id_from("", "", "", False), "")

    def test_on_this_machine(self):
        # The test can run on a host or in a docker container.
        docker_id = identity._docker_id()
        self.assertEqual(identity._object_id_state().docker_id, docker_id)
        # The id has 64 digits, or 12 when it comes from the host name. It is empty on a host.
        self.assertRegex(docker_id, r"^$|^[0-9a-f]{64}$|^[0-9a-f]{12}$")
        # A docker container always gives its id.
        if os.path.exists("/.dockerenv") and sys.platform == "linux":
            self.assertRegex(docker_id, r"^[0-9a-f]{64}$|^[0-9a-f]{12}$")

    def test_the_pid_field_follows_the_rules(self):
        # In docker: the first 2 bytes of the id of the container.
        self.assertEqual(identity._object_id_pid(CONTAINER_ID), int(CONTAINER_ID[:4], 16))
        # The full id and its short form give the same 2 bytes.
        self.assertEqual(identity._object_id_pid(CONTAINER_ID[:12]), int(CONTAINER_ID[:4], 16))
        # Outside docker: the process id, also when it is 1.
        self.assertEqual(identity._object_id_pid(""), os.getpid() & 0xFFFF)


@unittest.skipUnless(hasattr(os, "fork"), "fork is not available on this platform")
class TestFork(unittest.TestCase):
    def test_child_tags_its_ids_with_its_own_pid(self):
        # The process id is read on every call, so a forked child tags its ids with its own pid.
        # The counter of the child starts where the counter of the parent is, so without the pid
        # the two processes would generate the same ids.
        if identity._object_id_state().docker_id:
            self.skipTest("in docker the field holds the id of the container, not the pid")
        count = 20
        read_end, write_end = os.pipe()
        child_pid = os.fork()
        if child_pid == 0:
            try:
                os.close(read_end)
                os.write(write_end, b"".join(identity.new_object_id() for _ in range(count)))
            finally:
                os._exit(0)
        os.close(write_end)
        child_ids = b""
        while len(child_ids) < 12 * count:
            chunk = os.read(read_end, 12 * count - len(child_ids))
            if not chunk:
                break
            child_ids += chunk
        os.close(read_end)
        os.waitpid(child_pid, 0)
        parent_ids = [identity.new_object_id() for _ in range(count)]
        self.assertEqual(len(child_ids), 12 * count)
        parent_set = set(parent_ids)
        for i in range(count):
            child_id = child_ids[i * 12:(i + 1) * 12]
            self.assertNotIn(child_id, parent_set)
            self.assertEqual(child_id[7:9], struct.pack(">H", child_pid & 0xFFFF))


if __name__ == "__main__":
    unittest.main()
