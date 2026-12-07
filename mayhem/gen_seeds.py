#!/usr/bin/env python3
"""Write the seed inputs for the sshfs targets (run from the repo root).

An sftp-mode input is the SFTP server's side of the conversation: a sequence of packets, each
`u32 BE length` + type byte + body. The driver answers each request sshfs sends with the next
packet and sets its request id, so the ids written here (0) are placeholders.
"""
import os
import struct
import sys

u32 = lambda v: struct.pack(">I", v)
u64 = lambda v: struct.pack(">Q", v)
s = lambda b: u32(len(b)) + b


def pkt(t, body):
    return u32(len(body) + 1) + bytes([t]) + body


def version(exts=()):
    return pkt(2, u32(3) + b"".join(s(n) + s(v) for n, v in exts))


def attrs(mode, size=0, uid=1000, gid=1000):
    return u32(1 | 2 | 4 | 8) + u64(size) + u32(uid) + u32(gid) + u32(mode) + u32(1000) + u32(2000)


ID = u32(0)
ATTRS = lambda *a, **k: pkt(105, ID + attrs(*a, **k))
STATUS = lambda code, msg=b"": pkt(101, ID + u32(code) + s(msg) + s(b""))
HANDLE = lambda h: pkt(102, ID + s(h))
DATA = lambda d: pkt(103, ID + s(d))
NAME = lambda ents: pkt(104, ID + u32(len(ents)) + b"".join(s(n) + s(b"") + attrs(m, z) for n, m, z in ents))
STATVFS = pkt(201, ID + b"".join(u64(v) for v in (4096, 4096, 1000, 500, 400, 100, 50, 40, 0, 2, 255)))

EXTS = [(b"posix-rename@openssh.com", b"1"), (b"statvfs@openssh.com", b"2"),
        (b"hardlink@openssh.com", b"1"), (b"fsync@openssh.com", b"1")]
DIR, REG, LNK = 0o40755, 0o100644, 0o120777

session = b"".join([
    version(EXTS),
    ATTRS(DIR, 4096),               # check_root: lstat base path
    ATTRS(DIR, 4096),               # getattr /
    HANDLE(b"dh"),                  # opendir /
    NAME([(b"file", REG, 11), (b"link", LNK, 4), (b"sub", DIR, 4096)]),  # readdir (2 in flight)
    STATUS(1, b"EOF"),
    STATUS(1, b"EOF"),
    STATUS(1, b"EOF"),
    STATUS(0),                      # close dir
    NAME([(b"target", REG, 0)]),    # readlink /link
    HANDLE(b"fh"),                  # open /file
    ATTRS(REG, 11),                 # open: lstat
    DATA(b"hello world"),           # read
    STATUS(1, b"EOF"),              # read-ahead
    STATUS(1, b"EOF"),              # read2
    STATUS(0),                      # close
    STATVFS,                        # statfs
    HANDLE(b"nh"),                  # create /new
    ATTRS(REG, 0),
    STATUS(0),                      # write
    STATUS(0),                      # ftruncate
    STATUS(0),                      # flush / fsync
    STATUS(0),
    STATUS(0),                      # close
    STATUS(0),                      # mkdir
    STATUS(0),                      # symlink
    STATUS(0),                      # link
    STATUS(0),                      # rename
    STATUS(0),                      # chmod
    STATUS(0),                      # chown
    STATUS(0),                      # truncate
    STATUS(0),                      # utimens
    STATUS(0),                      # unlink
    STATUS(0),                      # rmdir
    HANDLE(b"mh"),                  # mknod
    STATUS(0),
])

seeds = {
    "sshfs-sftp": {
        "session": session,
        "version-only": version(EXTS),
        "zero-len-reply": version() + u32(0) + bytes([105]),  # malformed reply length (fix 43b2708186)
    },
    "sshfs-sftp-options": {"session": session},
    "sshfs-idmap": {
        "names": b"alice:1000\nbob:1001\n",
        "passwd": b"root:x:0:0:root:/root:/bin/sh\nmayhem:x:2000:2000::/mayhem:/bin/bash\n",
    },
    "sshfs-cli": {
        "basic": b"user@host:/dir\n.\n-o\nreconnect,ServerAliveInterval=15,workaround=rename,cache=no\n",
        "ipv6": b"[::1]:/srv\n.\n-o\nport=2222,idmap=user,ssh_command=ssh -v\n",
    },
}

root = sys.argv[1] if len(sys.argv) > 1 else "mayhem"
for target, files in seeds.items():
    d = os.path.join(root, target, "testsuite")
    os.makedirs(d, exist_ok=True)
    for name, data in files.items():
        with open(os.path.join(d, name), "wb") as f:
            f.write(data)
