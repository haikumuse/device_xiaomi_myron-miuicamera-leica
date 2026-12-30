"""Extract pinned OS4.0.5.0 camera inputs via verified Xiaomi OTA byte ranges.

cn405.json records full-payload operations as [partition offset, raw size,
operation type, ZIP offset, compressed size, operation SHA256]. File records
hold [size, block field, inode tail offset, EROFS layout, file SHA256].
Only the two indexed full OTAs and their observed EROFS layouts are supported.
"""
import bisect
import bz2
import concurrent.futures
import hashlib
import json
import lzma
from pathlib import Path
import struct
import sys
import time
import urllib.request

import lz4.block

HOSTS = ("cdnorg.d.miui.com", "bn.d.miui.com", "bigota.d.miui.com")


def download(task):
    rom, (offset, size, kind, pos, count, sha) = task
    for attempt in range(6):
        host = HOSTS[attempt % len(HOSTS)]
        url = f"https://{host}/{rom}"
        req = urllib.request.Request(url, headers={"Range": f"bytes={pos}-{pos+count-1}"})
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                if response.status != 206:
                    raise IOError(f"expected partial response, got {response.status}")
                data = response.read(count + 1)
            if len(data) != count or hashlib.sha256(data).hexdigest() != sha:
                raise IOError("wrong payload operation length or digest")
            break
        except OSError as exc:
            if attempt == 5:
                raise
            print(f"Retry {host} offset {pos}: {exc}", flush=True)
            time.sleep(1 + attempt)
    raw = {0: bytes, 1: bz2.decompress, 8: lzma.decompress}[kind](data)
    if len(raw) != size:
        raise IOError("wrong uncompressed operation length")
    return offset, raw


def extract(chunks, record):
    starts = sorted(chunks)

    def read(offset, length):
        buf = bytearray()
        while length:
            base = starts[bisect.bisect_right(starts, offset) - 1]
            block = chunks[base]
            if not base <= offset < base + len(block):
                raise ValueError(f"missing OTA range at {offset}")
            part = block[offset-base:offset-base+length]
            buf.extend(part)
            length -= len(part)
            offset += len(part)
        return bytes(buf)

    size, block, tail, layout, digest = record
    if layout == 2:  # flat data, final partial block stored inline
        end = size - size % 4096
        data = read(block * 4096, end) + read(tail, size - end)
    elif layout == 3:  # compact 4 KiB EROFS cluster indexes
        pos = (tail + 7) & ~7
        flags, algo, cluster = struct.unpack("<HBB", read(pos+4, 4))
        if flags not in (0, 1) or algo or cluster:
            raise ValueError("unexpected compression layout")
        pos += 8
        n = (size + 4095) // 4096
        head = min(n, (-pos % 32) // 4) if flags else n
        middle, rest = divmod(n - head, 16)
        packs = ([(2, 16)] * ((head+1)//2) + [(16, 14)] * middle
                 + [(2, 16)] * ((rest+1)//2))
        spans = []
        index = 0
        for entries, bits in packs:
            length = entries * bits // 8
            packed = int.from_bytes(read(pos, length), "little")
            physical = int.from_bytes(read(pos+length, 4), "little") + 1
            pos += length + 4
            for i in range(entries):
                value = (packed >> (i * bits)) & 0x3fff
                kind = value >> 12
                logical = index * 4096 + (value & 4095)
                index += 1
                if kind == 2 or logical >= size:
                    continue
                spans.append((logical, kind, physical))
                physical += 1
        data = bytearray()
        spans.append((size, None, None))
        for (start, kind, physical), (end, _, _) in zip(spans, spans[1:]):
            buf = read(physical * 4096, 4096)
            if kind == 1:
                buf = lz4.block.decompress(buf.lstrip(b"\0"), uncompressed_size=end-start)
            if kind not in (0, 1) or len(data) != start or len(buf) < end-start:
                raise ValueError("invalid cluster")
            data.extend(buf[:end-start])
    else:
        raise ValueError("unknown EROFS layout")
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("extracted file verification failed")
    return data


def main(output):
    manifest = json.loads(Path(__file__).with_name("cn405.json").read_text())
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for partition, spec in manifest.items():
            print("Fetching", partition, flush=True)
            chunks = dict(pool.map(download, [(spec["rom"], r) for r in spec["ranges"]]))
            for name, record in spec["files"].items():
                target = output / partition / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(extract(chunks, record))
                print("Verified", name, flush=True)
            del chunks


if __name__ == "__main__":
    main(Path(sys.argv[1]))

