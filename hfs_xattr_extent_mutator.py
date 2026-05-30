#!/usr/bin/env python3
from __future__ import annotations

import argparse
import dataclasses
import shutil
import struct
import sys
from pathlib import Path


BE16 = ">H"
BE32 = ">I"
BE64 = ">Q"

BT_HEADER_NODE = 1
BT_LEAF_NODE = -1

ATTR_INLINE_DATA = 0x10
ATTR_FORK_DATA = 0x20
ATTR_EXTENTS = 0x30

CATALOG_FILE_RECORD = 0x0002


def u16(buf, off):
    return struct.unpack_from(BE16, buf, off)[0]


def u32(buf, off):
    return struct.unpack_from(BE32, buf, off)[0]


def u64(buf, off):
    return struct.unpack_from(BE64, buf, off)[0]


def p32(buf, off, value):
    struct.pack_into(BE32, buf, off, value & 0xFFFFFFFF)


def p64(buf, off, value):
    struct.pack_into(BE64, buf, off, value & 0xFFFFFFFFFFFFFFFF)


def align2(value):
    return (value + 1) & ~1


@dataclasses.dataclass
class ForkData:
    logical_size: int
    clump_size: int
    total_blocks: int
    extents: list


@dataclasses.dataclass
class BTreeHeader:
    root_node: int
    first_leaf: int
    last_leaf: int
    leaf_records: int
    node_size: int
    total_nodes: int


@dataclasses.dataclass
class AttrRecord:
    node: int
    record_index: int
    record_start: int
    record_end: int
    image_record_start: int
    name: str
    file_id: int
    start_block: int
    record_type: int
    data_off: int
    fork_off: int
    fork: ForkData | None
    extents: list | None
    raw_len: int


@dataclasses.dataclass
class CatalogFileRecord:
    node: int
    record_index: int
    record_start: int
    record_end: int
    image_record_start: int
    parent_id: int
    name: str
    file_id: int
    data_fork: ForkData
    raw_len: int


class HFSImage:
    def __init__(self, path):
        self.path = Path(path)
        self.data = bytearray(self.path.read_bytes())
        self.block_size = 0
        self.total_blocks = 0
        self.free_blocks = 0
        self.next_allocation = 0
        self.allocation_fork = None
        self.catalog_fork = None
        self.attributes_fork = None
        self.catalog_header = None
        self.attributes_header = None
        self._parse_volume_header()
        self._parse_catalog_header()
        self._parse_attributes_header()

    def _parse_volume_header(self):
        base = 1024
        sig = bytes(self.data[base : base + 2])
        if sig not in (b"H+", b"HX"):
            raise ValueError(f"{self.path}: missing HFS+ signature at +1024")
        self.block_size = u32(self.data, base + 0x28)
        self.total_blocks = u32(self.data, base + 0x2c)
        self.free_blocks = u32(self.data, base + 0x30)
        self.next_allocation = u32(self.data, base + 0x34)
        self.allocation_fork = self._parse_fork(base + 0x70)
        self.catalog_fork = self._parse_fork(base + 0x110)
        self.attributes_fork = self._parse_fork(base + 0x160)

    def _parse_fork(self, off):
        logical_size = u64(self.data, off)
        clump_size = u32(self.data, off + 8)
        total_blocks = u32(self.data, off + 12)
        extents = []
        for i in range(8):
            eoff = off + 16 + i * 8
            extents.append((u32(self.data, eoff), u32(self.data, eoff + 4)))
        return ForkData(logical_size, clump_size, total_blocks, extents)

    def _fork_logical_to_image(self, fork, logical_off):
        cursor = 0
        for start, count in fork.extents:
            if count == 0:
                continue
            run_size = count * self.block_size
            if logical_off < cursor + run_size:
                return start * self.block_size + (logical_off - cursor)
            cursor += run_size
        raise ValueError(f"logical offset 0x{logical_off:x} is outside fork extents")

    def read_fork(self, fork, logical_off, size):
        out = bytearray()
        remaining = size
        pos = logical_off
        while remaining:
            image_off = self._fork_logical_to_image(fork, pos)
            run_left = self._contiguous_fork_run_left(fork, pos)
            take = min(remaining, run_left)
            out.extend(self.data[image_off : image_off + take])
            pos += take
            remaining -= take
        return bytes(out)

    def _contiguous_fork_run_left(self, fork, logical_off):
        cursor = 0
        for _start, count in fork.extents:
            if count == 0:
                continue
            run_size = count * self.block_size
            if logical_off < cursor + run_size:
                return cursor + run_size - logical_off
            cursor += run_size
        return 0

    def image_off_for_attr_logical(self, logical_off):
        return self._fork_logical_to_image(self.attributes_fork, logical_off)

    def block_allocated(self, block):
        if block < 0 or block >= self.total_blocks:
            raise ValueError(f"block 0x{block:x} is outside the volume")
        byte = self.read_fork(self.allocation_fork, block // 8, 1)[0]
        bit = 7 - (block % 8)
        return bool(byte & (1 << bit))

    def set_block_allocated(self, buf, block, allocated):
        if block < 0 or block >= self.total_blocks:
            raise ValueError(f"block 0x{block:x} is outside the volume")
        image_off = self._fork_logical_to_image(self.allocation_fork, block // 8)
        bit = 7 - (block % 8)
        mask = 1 << bit
        old_byte = buf[image_off]
        old_allocated = bool(old_byte & mask)
        if allocated:
            buf[image_off] = old_byte | mask
        else:
            buf[image_off] = old_byte & ~mask
        return image_off, old_allocated, bool(buf[image_off] & mask), old_byte, buf[image_off]

    def _parse_btree_header(self, fork, label):
        for candidate in (512, 1024, 2048, 4096, 8192, 16384, 32768):
            if candidate > fork.logical_size:
                continue
            node = self.read_fork(fork, 0, candidate)
            kind = struct.unpack_from(">b", node, 8)[0]
            num_records = u16(node, 10)
            if kind != BT_HEADER_NODE or num_records == 0 or num_records > 8:
                continue
            offsets = record_offsets(node, candidate, num_records)
            if not offsets or offsets[0] != 14:
                continue
            rec0 = offsets[0]
            node_size = u16(node, rec0 + 18)
            if node_size != candidate:
                continue
            return BTreeHeader(
                root_node=u32(node, rec0 + 2),
                leaf_records=u32(node, rec0 + 6),
                first_leaf=u32(node, rec0 + 10),
                last_leaf=u32(node, rec0 + 14),
                node_size=node_size,
                total_nodes=u32(node, rec0 + 22),
            )
        raise ValueError(f"could not identify {label} B-tree header node size")

    def _parse_catalog_header(self):
        self.catalog_header = self._parse_btree_header(self.catalog_fork, "catalog")

    def _parse_attributes_header(self):
        self.attributes_header = self._parse_btree_header(self.attributes_fork, "attributes")

    def attr_records(self):
        hdr = self.attributes_header
        node_num = hdr.first_leaf
        seen = set()
        while node_num:
            if node_num in seen:
                raise ValueError(f"cycle in leaf chain at node {node_num}")
            seen.add(node_num)
            logical = node_num * hdr.node_size
            node = self.read_fork(self.attributes_fork, logical, hdr.node_size)
            f_link = u32(node, 0)
            kind = struct.unpack_from(">b", node, 8)[0]
            num_records = u16(node, 10)
            if kind != BT_LEAF_NODE:
                raise ValueError(f"node {node_num}: expected leaf kind, got {kind}")
            offsets = record_offsets(node, hdr.node_size, num_records)
            base_image = self.image_off_for_attr_logical(logical)
            for idx in range(num_records):
                start = offsets[idx]
                end = offsets[idx + 1]
                if start >= end or end > hdr.node_size:
                    continue
                raw = node[start:end]
                parsed = parse_attr_record(raw)
                if parsed is None:
                    continue
                name, file_id, start_block, record_type, data_off, fork_off, fork, extents = parsed
                yield AttrRecord(
                    node=node_num,
                    record_index=idx,
                    record_start=start,
                    record_end=end,
                    image_record_start=base_image + start,
                    name=name,
                    file_id=file_id,
                    start_block=start_block,
                    record_type=record_type,
                    data_off=data_off,
                    fork_off=fork_off,
                    fork=fork,
                    extents=extents,
                    raw_len=len(raw),
                )
            node_num = f_link

    def catalog_file_records(self):
        hdr = self.catalog_header
        node_num = hdr.first_leaf
        seen = set()
        while node_num:
            if node_num in seen:
                raise ValueError(f"cycle in catalog leaf chain at node {node_num}")
            seen.add(node_num)
            logical = node_num * hdr.node_size
            node = self.read_fork(self.catalog_fork, logical, hdr.node_size)
            f_link = u32(node, 0)
            kind = struct.unpack_from(">b", node, 8)[0]
            num_records = u16(node, 10)
            if kind != BT_LEAF_NODE:
                raise ValueError(f"catalog node {node_num}: expected leaf kind, got {kind}")
            offsets = record_offsets(node, hdr.node_size, num_records)
            base_image = self._fork_logical_to_image(self.catalog_fork, logical)
            for idx in range(num_records):
                start = offsets[idx]
                end = offsets[idx + 1]
                if start >= end or end > hdr.node_size:
                    continue
                raw = node[start:end]
                parsed = parse_catalog_file_record(raw)
                if parsed is None:
                    continue
                parent_id, name, file_id, data_fork = parsed
                yield CatalogFileRecord(
                    node=node_num,
                    record_index=idx,
                    record_start=start,
                    record_end=end,
                    image_record_start=base_image + start,
                    parent_id=parent_id,
                    name=name,
                    file_id=file_id,
                    data_fork=data_fork,
                    raw_len=len(raw),
                )
            node_num = f_link


def record_offsets(node, node_size, num_records):
    offsets = [u16(node, node_size - 2 * (i + 1)) for i in range(num_records + 1)]
    return offsets


def parse_fork_from_record(raw, off):
    if off + 80 > len(raw):
        return None
    logical_size = u64(raw, off)
    clump_size = u32(raw, off + 8)
    total_blocks = u32(raw, off + 12)
    extents = []
    for i in range(8):
        eoff = off + 16 + i * 8
        extents.append((u32(raw, eoff), u32(raw, eoff + 4)))
    return ForkData(logical_size, clump_size, total_blocks, extents)


def parse_attr_record(raw):
    if len(raw) < 18:
        return None
    key_len = u16(raw, 0)
    if key_len < 12 or 2 + key_len > len(raw):
        return None
    file_id = u32(raw, 4)
    start_block = u32(raw, 8)
    name_len = u16(raw, 12)
    name_start = 14
    name_end = name_start + name_len * 2
    if name_end > len(raw):
        return None
    name_bytes = raw[name_start:name_end]
    try:
        name = name_bytes.decode("utf-16-be")
    except UnicodeDecodeError:
        name = name_bytes.hex()
    data_off = align2(2 + key_len)
    if data_off + 4 > len(raw):
        return None
    record_type = u32(raw, data_off)
    fork = None
    fork_off = -1
    extents = None
    if record_type == ATTR_FORK_DATA:
        fork_off = data_off + 8
        fork = parse_fork_from_record(raw, fork_off)
    elif record_type == ATTR_EXTENTS:
        eoff = data_off + 8
        if eoff + 64 <= len(raw):
            extents = []
            for idx in range(8):
                off = eoff + idx * 8
                extents.append((u32(raw, off), u32(raw, off + 4)))
    return name, file_id, start_block, record_type, data_off, fork_off, fork, extents


def parse_catalog_file_record(raw):
    if len(raw) < 2 + 6:
        return None
    key_len = u16(raw, 0)
    if key_len < 6 or 2 + key_len > len(raw):
        return None
    parent_id = u32(raw, 2)
    name_len = u16(raw, 6)
    name_start = 8
    name_end = name_start + name_len * 2
    if name_end > len(raw) or name_end > 2 + key_len:
        return None
    name_bytes = raw[name_start:name_end]
    try:
        name = name_bytes.decode("utf-16-be")
    except UnicodeDecodeError:
        name = name_bytes.hex()
    data_off = align2(2 + key_len)
    if data_off + 168 > len(raw):
        return None
    record_type = u16(raw, data_off)
    if record_type != CATALOG_FILE_RECORD:
        return None
    file_id = u32(raw, data_off + 8)
    data_fork = parse_fork_from_record(raw, data_off + 88)
    if data_fork is None:
        return None
    return parent_id, name, file_id, data_fork


def describe_record(rec):
    kind = {
        ATTR_INLINE_DATA: "inline",
        ATTR_FORK_DATA: "fork",
        ATTR_EXTENTS: "extents",
    }.get(rec.record_type, f"0x{rec.record_type:x}")
    print(
        f"node={rec.node:<3} rec={rec.record_index:<2} "
        f"fileID={rec.file_id:<5} startBlock={rec.start_block:<5} "
        f"type={kind:<7} imageOff=0x{rec.image_record_start:x} "
        f"name={rec.name!r}"
    )
    if rec.fork:
        total = sum(count for start, count in rec.fork.extents if start and count)
        print(
            f"  logical=0x{rec.fork.logical_size:x} totalBlocks={rec.fork.total_blocks} "
            f"primarySum={total}"
        )
        for idx, (start, count) in enumerate(rec.fork.extents):
            if start or count:
                print(f"  extent[{idx}] start=0x{start:x} count=0x{count:x}")
    if rec.extents:
        total = sum(count for start, count in rec.extents if start and count)
        print(f"  overflowSum={total}")
        for idx, (start, count) in enumerate(rec.extents):
            if start or count:
                print(f"  overflow[{idx}] start=0x{start:x} count=0x{count:x}")


def checked_count_sum(extents):
    total = 0
    for _start, count in extents:
        total += count
        if total > 0xFFFFFFFF:
            return total & 0xFFFFFFFF, "carry"
        if count == 0:
            break
    if total == 0:
        return total, "zero"
    return total, "ok"


def audit_25f_extent_predicates(records):
    by_key = {}
    for rec in records:
        by_key.setdefault((rec.file_id, rec.name), []).append(rec)
    for key_records in by_key.values():
        forks = [rec for rec in key_records if rec.record_type == ATTR_FORK_DATA and rec.fork]
        if not forks:
            continue
        overflows = sorted(
            [rec for rec in key_records if rec.record_type == ATTR_EXTENTS and rec.extents],
            key=lambda rec: rec.start_block,
        )
        for rec in forks:
            total_blocks = rec.fork.total_blocks
            primary_sum, primary_state = checked_count_sum(rec.fork.extents)
            primary_ok = primary_state == "ok" and primary_sum <= total_blocks
            print(
                f"25F_SUM name={rec.name!r} forkTotal=0x{total_blocks:x} "
                f"primarySum=0x{primary_sum:x} state={primary_state} "
                f"ok={int(primary_ok)}"
            )
            seen = primary_sum if primary_ok else 0
            remaining = total_blocks - seen if primary_ok else total_blocks
            for ov in overflows:
                ov_sum, ov_state = checked_count_sum(ov.extents or [])
                ov_ok = primary_ok and ov_state == "ok" and ov_sum <= remaining
                print(
                    f"25F_SUM name={ov.name!r} overflowStart=0x{ov.start_block:x} "
                    f"remainingBefore=0x{remaining:x} overflowSum=0x{ov_sum:x} "
                    f"state={ov_state} ok={int(ov_ok)}"
                )
                if ov_ok:
                    seen += ov_sum
                    remaining -= ov_sum
            if primary_ok and seen < total_blocks:
                print(
                    f"25F_SUM name={rec.name!r} missingExtents "
                    f"seen=0x{seen:x} total=0x{total_blocks:x}"
                )


def audit_attr_block_overlaps(records):
    owners = {}
    for rec in records:
        extents = []
        if rec.fork:
            extents = rec.fork.extents
        elif rec.extents:
            extents = rec.extents
        for idx, (start, count) in enumerate(extents):
            if start == 0 or count == 0:
                continue
            for block in range(start, start + count):
                owners.setdefault(block, []).append(
                    f"{rec.name}:type=0x{rec.record_type:x}:recStart=0x{rec.start_block:x}:ext={idx}"
                )
    overlaps = [(block, names) for block, names in owners.items() if len(names) > 1]
    if not overlaps:
        print("ATTR_OVERLAP none")
        return
    print(f"ATTR_OVERLAP count={len(overlaps)}")
    for block, names in overlaps[:64]:
        print(f"ATTR_OVERLAP block=0x{block:x} owners={';'.join(names)}")
    if len(overlaps) > 64:
        print(f"ATTR_OVERLAP truncated={len(overlaps) - 64}")


def add_extent_owners(owners, extents, owner):
    for idx, (start, count) in enumerate(extents):
        if start == 0 or count == 0:
            continue
        for block in range(start, start + count):
            owners.setdefault(block, []).append(f"{owner}:ext={idx}")


def audit_attr_catalog_overlaps(attr_records, catalog_records):
    owners = {}
    for rec in attr_records:
        if rec.fork:
            add_extent_owners(
                owners,
                rec.fork.extents,
                f"attr:{rec.name}:type=0x{rec.record_type:x}:recStart=0x{rec.start_block:x}",
            )
        elif rec.extents:
            add_extent_owners(
                owners,
                rec.extents,
                f"attr:{rec.name}:type=0x{rec.record_type:x}:recStart=0x{rec.start_block:x}",
            )
    for rec in catalog_records:
        add_extent_owners(
            owners,
            rec.data_fork.extents,
            f"file:{rec.name}:id={rec.file_id}:parent={rec.parent_id}",
        )
    overlaps = []
    for block, names in owners.items():
        has_attr = any(name.startswith("attr:") for name in names)
        has_file = any(name.startswith("file:") for name in names)
        if has_attr and has_file:
            overlaps.append((block, names))
    if not overlaps:
        print("ATTR_CATALOG_OVERLAP none")
        return
    print(f"ATTR_CATALOG_OVERLAP count={len(overlaps)}")
    for block, names in overlaps[:64]:
        print(f"ATTR_CATALOG_OVERLAP block=0x{block:x} owners={';'.join(names)}")
    if len(overlaps) > 64:
        print(f"ATTR_CATALOG_OVERLAP truncated={len(overlaps) - 64}")


def print_catalog_block_owners(catalog_records, blocks):
    wanted = set(blocks)
    owners = {block: [] for block in wanted}
    for rec in catalog_records:
        for idx, (start, count) in enumerate(rec.data_fork.extents):
            if start == 0 or count == 0:
                continue
            for block in wanted:
                if start <= block < start + count:
                    owners[block].append(
                        f"file:{rec.name}:id={rec.file_id}:parent={rec.parent_id}:ext={idx}:"
                        f"run=0x{start:x}+0x{count:x}"
                    )
    for block in blocks:
        names = owners.get(block, [])
        if names:
            print(f"CATALOG_BLOCK block=0x{block:x} owners={';'.join(names)}")
        else:
            print(f"CATALOG_BLOCK block=0x{block:x} owners=none")


def choose_mutation(rec):
    if rec.fork is None:
        raise ValueError("selected record is not ATTR_FORK_DATA")
    total_blocks = rec.fork.total_blocks
    nonzero = [(idx, start, count) for idx, (start, count) in enumerate(rec.fork.extents) if start and count]
    if not nonzero:
        raise ValueError("selected fork has no nonzero primary extent")
    first_idx, first_start, first_count = nonzero[0]
    if first_count > total_blocks:
        raise ValueError("first extent is already individually malformed")
    empty_idx = None
    for idx, (start, count) in enumerate(rec.fork.extents):
        if idx == first_idx:
            continue
        if start == 0 and count == 0:
            empty_idx = idx
            break
    if empty_idx is None:
        raise ValueError("no empty primary extent slot available")
    new_first_count = total_blocks
    new_second_start = first_start
    new_second_count = 1
    if first_count < total_blocks:
        new_second_start = first_start + first_count
    return first_idx, new_first_count, empty_idx, new_second_start, new_second_count


def mutate_sum_over_total(image, rec, out_path):
    out_path = Path(out_path)
    shutil.copyfile(image.path, out_path)
    mutated = bytearray(out_path.read_bytes())
    first_idx, first_count, second_idx, second_start, second_count = choose_mutation(rec)
    fork_image_off = rec.image_record_start + rec.fork_off
    first_count_off = fork_image_off + 16 + first_idx * 8 + 4
    second_start_off = fork_image_off + 16 + second_idx * 8
    second_count_off = second_start_off + 4
    p32(mutated, first_count_off, first_count)
    p32(mutated, second_start_off, second_start)
    p32(mutated, second_count_off, second_count)
    out_path.write_bytes(mutated)
    print(f"wrote {out_path}")
    print(
        "mutation "
        f"name={rec.name!r} totalBlocks={rec.fork.total_blocks} "
        f"extent[{first_idx}].count=0x{first_count:x} "
        f"extent[{second_idx}]=(start=0x{second_start:x}, count=0x{second_count:x})"
    )
    print(
        "patch_offsets "
        f"first_count=0x{first_count_off:x} "
        f"second_start=0x{second_start_off:x} "
        f"second_count=0x{second_count_off:x}"
    )


def build_attr_extents_record(file_id, name, start_block, extents):
    name_bytes = name.encode("utf-16-be")
    key_len = 12 + len(name_bytes)
    record = bytearray()
    record.extend(struct.pack(BE16, key_len))
    record.extend(struct.pack(BE16, 0))
    record.extend(struct.pack(BE32, file_id))
    record.extend(struct.pack(BE32, start_block))
    record.extend(struct.pack(BE16, len(name_bytes) // 2))
    record.extend(name_bytes)
    while len(record) < align2(2 + key_len):
        record.append(0)
    record.extend(struct.pack(BE32, ATTR_EXTENTS))
    record.extend(struct.pack(BE32, 0))
    for idx in range(8):
        start, count = extents[idx] if idx < len(extents) else (0, 0)
        record.extend(struct.pack(BE32, start))
        record.extend(struct.pack(BE32, count))
    return bytes(record)


def insert_leaf_record(image, buf, node_num, insert_idx, record):
    hdr = image.attributes_header
    node_logical = node_num * hdr.node_size
    node_image_off = image.image_off_for_attr_logical(node_logical)
    node = bytearray(buf[node_image_off : node_image_off + hdr.node_size])
    num_records = u16(node, 10)
    if insert_idx < 0 or insert_idx > num_records:
        raise ValueError("invalid insert index")
    offsets = record_offsets(node, hdr.node_size, num_records)
    insert_pos = offsets[insert_idx]
    free_pos = offsets[-1]
    record_len = len(record)
    offset_table_start = hdr.node_size - 2 * (num_records + 2)
    if free_pos + record_len > offset_table_start:
        raise ValueError("leaf node does not have enough free space")

    node[insert_pos + record_len : free_pos + record_len] = node[insert_pos:free_pos]
    node[insert_pos : insert_pos + record_len] = record

    new_offsets = []
    for idx in range(num_records + 1):
        if idx < insert_idx:
            new_offsets.append(offsets[idx])
        elif idx == insert_idx:
            new_offsets.append(insert_pos)
        else:
            new_offsets.append(offsets[idx - 1] + record_len)
    new_offsets.append(free_pos + record_len)

    struct.pack_into(BE16, node, 10, num_records + 1)
    for idx, off in enumerate(new_offsets):
        struct.pack_into(BE16, node, hdr.node_size - 2 * (idx + 1), off)
    buf[node_image_off : node_image_off + hdr.node_size] = node
    return node_image_off + insert_pos, record_len


def increment_leaf_record_count(image, buf):
    hdr = image.attributes_header
    node_image_off = image.image_off_for_attr_logical(0)
    node = bytearray(buf[node_image_off : node_image_off + hdr.node_size])
    num_records = u16(node, 10)
    offsets = record_offsets(node, hdr.node_size, num_records)
    header_rec = offsets[0]
    leaf_records_off = node_image_off + header_rec + 6
    old = u32(buf, leaf_records_off)
    p32(buf, leaf_records_off, old + 1)
    return old + 1


def mutate_with_overflow_record(image, rec, out_path, malformed=False, grow_logical=False,
                                total_blocks_override=None, next_allocation=None,
                                overlap_blocks=None):
    if rec.fork is None:
        raise ValueError("selected record is not ATTR_FORK_DATA")
    if rec.fork.total_blocks < 16:
        raise ValueError("overflow-record strategy expects at least 16 total blocks")
    nonzero = [(idx, start, count) for idx, (start, count) in enumerate(rec.fork.extents) if start and count]
    if not nonzero:
        raise ValueError("selected fork has no source extent")
    source_start, _source_count = nonzero[0][1], nonzero[0][2]

    out_path = Path(out_path)
    shutil.copyfile(image.path, out_path)
    mutated = bytearray(out_path.read_bytes())

    fork_image_off = rec.image_record_start + rec.fork_off
    if overlap_blocks is not None and overlap_blocks < 0:
        raise ValueError("--overlap-blocks must be non-negative")
    effective_total_blocks = (
        total_blocks_override if total_blocks_override is not None else rec.fork.total_blocks
    )
    if overlap_blocks is not None and total_blocks_override is None:
        effective_total_blocks = rec.fork.total_blocks + overlap_blocks
    logical_blocks = (
        effective_total_blocks
        if total_blocks_override is not None or overlap_blocks is not None
        else rec.fork.total_blocks + 1
    )
    if grow_logical:
        p64(mutated, fork_image_off, logical_blocks * image.block_size)
    if total_blocks_override is not None or overlap_blocks is not None:
        p32(mutated, fork_image_off + 12, effective_total_blocks)
    if next_allocation is not None:
        if next_allocation >= image.total_blocks:
            raise ValueError("--next-allocation is outside the volume")
        p32(mutated, 1024 + 0x34, next_allocation)

    primary = [(source_start + i, 1) for i in range(8)]
    overflow = [(source_start + 8 + i, 1) for i in range(8)]
    if malformed:
        overflow[-1] = (overflow[-1][0], 2)
    if overlap_blocks is not None:
        overflow[-1] = (overflow[-1][0], 1 + overlap_blocks)

    for idx, (start, count) in enumerate(primary):
        eoff = fork_image_off + 16 + idx * 8
        p32(mutated, eoff, start)
        p32(mutated, eoff + 4, count)

    overflow_start_block = sum(count for _start, count in primary)
    overflow_record = build_attr_extents_record(rec.file_id, rec.name, overflow_start_block, overflow)
    inserted_off, inserted_len = insert_leaf_record(
        image, mutated, rec.node, rec.record_index + 1, overflow_record
    )
    leaf_records = increment_leaf_record_count(image, mutated)
    out_path.write_bytes(mutated)

    print(f"wrote {out_path}")
    print(
        f"overflow_record name={rec.name!r} startBlock={overflow_start_block} "
        f"malformed={int(malformed)} growLogical={int(grow_logical)} "
        f"overlapBlocks={(overlap_blocks if overlap_blocks is not None else 'default')} "
        f"insertedOff=0x{inserted_off:x} insertedLen=0x{inserted_len:x} "
        f"leafRecords={leaf_records}"
    )
    print(
        f"fork_patch forkOff=0x{fork_image_off:x} totalBlocks={effective_total_blocks} "
        f"logical=0x{(logical_blocks * image.block_size if grow_logical else rec.fork.logical_size):x} "
        f"nextAllocation=0x{(next_allocation if next_allocation is not None else image.next_allocation):x}"
    )


def patch_next_allocation(image, out_path, next_allocation):
    if next_allocation >= image.total_blocks:
        raise ValueError("--patch-next-allocation is outside the volume")
    out_path = Path(out_path)
    shutil.copyfile(image.path, out_path)
    mutated = bytearray(out_path.read_bytes())
    p32(mutated, 1024 + 0x34, next_allocation)
    out_path.write_bytes(mutated)
    print(f"wrote {out_path}")
    print(
        f"nextAllocation 0x{image.next_allocation:x} -> 0x{next_allocation:x} "
        f"patchOff=0x{1024 + 0x34:x}"
    )


def patch_block_state(image, out_path, block, allocated, next_allocation=None, free_blocks=None):
    out_path = Path(out_path)
    shutil.copyfile(image.path, out_path)
    mutated = bytearray(out_path.read_bytes())
    bitmap_off, old_allocated, new_allocated, old_byte, new_byte = image.set_block_allocated(
        mutated, block, allocated
    )
    if free_blocks is None:
        if old_allocated and not new_allocated:
            free_blocks = image.free_blocks + 1
        elif not old_allocated and new_allocated:
            free_blocks = image.free_blocks - 1
        else:
            free_blocks = image.free_blocks
    p32(mutated, 1024 + 0x30, free_blocks)
    if next_allocation is not None:
        if next_allocation >= image.total_blocks:
            raise ValueError("--block-next-allocation is outside the volume")
        p32(mutated, 1024 + 0x34, next_allocation)
    out_path.write_bytes(mutated)
    print(f"wrote {out_path}")
    print(
        f"block_state block=0x{block:x} old={'allocated' if old_allocated else 'free'} "
        f"new={'allocated' if new_allocated else 'free'} bitmapOff=0x{bitmap_off:x} "
        f"byte=0x{old_byte:02x}->0x{new_byte:02x}"
    )
    print(
        f"volume_header freeBlocks 0x{image.free_blocks:x}->0x{free_blocks:x} "
        f"nextAllocation 0x{image.next_allocation:x}->"
        f"0x{(next_allocation if next_allocation is not None else image.next_allocation):x}"
    )


def patch_attr_fork_first_extent(image, rec, out_path, start, count, logical_blocks=None,
                                 total_blocks=None):
    if rec.fork is None:
        raise ValueError("selected record is not ATTR_FORK_DATA")
    if start < 0 or start >= image.total_blocks:
        raise ValueError("--fork-first-start is outside the volume")
    if count <= 0 or start + count > image.total_blocks:
        raise ValueError("--fork-first-count is outside the volume")
    if logical_blocks is None:
        logical_blocks = count
    if total_blocks is None:
        total_blocks = count
    if logical_blocks <= 0 or total_blocks <= 0:
        raise ValueError("logical/total block counts must be positive")

    out_path = Path(out_path)
    shutil.copyfile(image.path, out_path)
    mutated = bytearray(out_path.read_bytes())
    fork_image_off = rec.image_record_start + rec.fork_off

    p64(mutated, fork_image_off, logical_blocks * image.block_size)
    p32(mutated, fork_image_off + 12, total_blocks)
    for idx in range(8):
        eoff = fork_image_off + 16 + idx * 8
        if idx == 0:
            p32(mutated, eoff, start)
            p32(mutated, eoff + 4, count)
        else:
            p32(mutated, eoff, 0)
            p32(mutated, eoff + 4, 0)
    out_path.write_bytes(mutated)
    print(f"wrote {out_path}")
    print(
        f"fork_first_extent name={rec.name!r} forkOff=0x{fork_image_off:x} "
        f"logicalBlocks=0x{logical_blocks:x} totalBlocks=0x{total_blocks:x} "
        f"extent0=(start=0x{start:x}, count=0x{count:x})"
    )


def main():
    ap = argparse.ArgumentParser(description="Scan and mutate HFS+ xattr fork records.")
    ap.add_argument("image")
    ap.add_argument("--name", help="only print or mutate records with this xattr name")
    ap.add_argument("--mutate-out", help="write a mutated copy using sum-over-total primary extents")
    ap.add_argument("--overflow-out", help="write a copy that moves half the data to one overflow record")
    ap.add_argument("--malformed-overflow", action="store_true", help="make the synthesized overflow extent sum exceed totalBlocks")
    ap.add_argument("--grow-logical", action="store_true", help="grow logicalSize by one block for overflow mutations")
    ap.add_argument(
        "--overlap-blocks",
        type=lambda s: int(s, 0),
        help=(
            "for overflow mutations, extend the final source extent across this many "
            "blocks after the original fork; defaults totalBlocks to original+N"
        ),
    )
    ap.add_argument(
        "--total-blocks",
        type=lambda s: int(s, 0),
        help="override fork totalBlocks for overflow mutations",
    )
    ap.add_argument(
        "--next-allocation",
        type=lambda s: int(s, 0),
        help="override the volume header nextAllocation block in overflow mutations",
    )
    ap.add_argument(
        "--patch-next-allocation-out",
        help="write a copy with only the volume header nextAllocation patched",
    )
    ap.add_argument(
        "--patch-next-allocation",
        type=lambda s: int(s, 0),
        help="new nextAllocation value for --patch-next-allocation-out",
    )
    ap.add_argument("--block-state-out", help="write a copy with one allocation bitmap bit changed")
    ap.add_argument("--block-state-block", type=lambda s: int(s, 0), help="block for --block-state-out")
    ap.add_argument(
        "--block-state",
        choices=("allocated", "free"),
        help="new bitmap state for --block-state-out",
    )
    ap.add_argument(
        "--block-state-free-blocks",
        type=lambda s: int(s, 0),
        help="override volume-header freeBlocks for --block-state-out",
    )
    ap.add_argument(
        "--block-state-next-allocation",
        type=lambda s: int(s, 0),
        help="override volume-header nextAllocation for --block-state-out",
    )
    ap.add_argument("--fork-patch-out", help="write a copy with the selected xattr fork pointed at one extent")
    ap.add_argument("--fork-first-start", type=lambda s: int(s, 0), help="first extent start block for --fork-patch-out")
    ap.add_argument("--fork-first-count", type=lambda s: int(s, 0), default=1, help="first extent block count for --fork-patch-out")
    ap.add_argument("--fork-logical-blocks", type=lambda s: int(s, 0), help="logical block count for --fork-patch-out")
    ap.add_argument("--fork-total-blocks", type=lambda s: int(s, 0), help="totalBlocks for --fork-patch-out")
    ap.add_argument(
        "--check-blocks",
        help="comma-separated allocation bitmap blocks to print",
    )
    ap.add_argument(
        "--block-range",
        help="print allocation bitmap runs for start:end",
    )
    ap.add_argument(
        "--audit-25f",
        action="store_true",
        help="print whether attr extent sums pass the 26.5 checked-count predicates",
    )
    ap.add_argument(
        "--audit-overlaps",
        action="store_true",
        help="print attr data-block overlaps between xattr records",
    )
    ap.add_argument(
        "--audit-catalog-overlaps",
        action="store_true",
        help="print data-block overlaps between xattr records and catalog file records",
    )
    ap.add_argument(
        "--catalog-blocks",
        help="comma-separated blocks to resolve against catalog file data-fork extents",
    )
    args = ap.parse_args()

    image = HFSImage(args.image)
    print(
        f"volume blockSize=0x{image.block_size:x} "
        f"totalBlocks=0x{image.total_blocks:x} "
        f"freeBlocks=0x{image.free_blocks:x} "
        f"nextAllocation=0x{image.next_allocation:x} "
        f"attrsLogical=0x{image.attributes_fork.logical_size:x} "
        f"attrsNodeSize=0x{image.attributes_header.node_size:x} "
        f"firstLeaf={image.attributes_header.first_leaf} "
        f"leafRecords={image.attributes_header.leaf_records}"
    )
    records = list(image.attr_records())
    catalog_records = None
    matches = [r for r in records if args.name is None or r.name == args.name]
    if not matches:
        print("no matching xattr records", file=sys.stderr)
        if not args.catalog_blocks:
            return 1
    for rec in matches:
        describe_record(rec)
    if args.check_blocks:
        for item in args.check_blocks.split(","):
            item = item.strip()
            if not item:
                continue
            block = int(item, 0)
            state = "allocated" if image.block_allocated(block) else "free"
            print(f"block[0x{block:x}]={state}")
    if args.block_range:
        start_s, end_s = args.block_range.split(":", 1)
        start = int(start_s, 0)
        end = int(end_s, 0)
        if end < start:
            raise ValueError("--block-range end is before start")
        run_start = start
        run_state = image.block_allocated(start)
        for block in range(start + 1, end + 1):
            state = image.block_allocated(block)
            if state == run_state:
                continue
            print(
                f"blocks[0x{run_start:x}..0x{block - 1:x}]="
                f"{'allocated' if run_state else 'free'}"
            )
            run_start = block
            run_state = state
        print(
            f"blocks[0x{run_start:x}..0x{end:x}]="
            f"{'allocated' if run_state else 'free'}"
        )
    if args.audit_25f:
        audit_25f_extent_predicates(matches)
    if args.audit_overlaps:
        audit_attr_block_overlaps(matches)
    if args.audit_catalog_overlaps:
        catalog_records = list(image.catalog_file_records())
        audit_attr_catalog_overlaps(matches, catalog_records)
    if args.catalog_blocks:
        if catalog_records is None:
            catalog_records = list(image.catalog_file_records())
        blocks = []
        for item in args.catalog_blocks.split(","):
            item = item.strip()
            if item:
                blocks.append(int(item, 0))
        print_catalog_block_owners(catalog_records, blocks)
    if args.mutate_out:
        target = next((r for r in matches if r.record_type == ATTR_FORK_DATA), None)
        if target is None:
            print("no matching ATTR_FORK_DATA record to mutate", file=sys.stderr)
            return 1
        mutate_sum_over_total(image, target, args.mutate_out)
    if args.overflow_out:
        target = next((r for r in matches if r.record_type == ATTR_FORK_DATA), None)
        if target is None:
            print("no matching ATTR_FORK_DATA record to mutate", file=sys.stderr)
            return 1
        mutate_with_overflow_record(
            image,
            target,
            args.overflow_out,
            malformed=args.malformed_overflow,
            grow_logical=args.grow_logical,
            total_blocks_override=args.total_blocks,
            next_allocation=args.next_allocation,
            overlap_blocks=args.overlap_blocks,
        )
    if args.patch_next_allocation_out:
        if args.patch_next_allocation is None:
            print("--patch-next-allocation-out requires --patch-next-allocation", file=sys.stderr)
            return 2
        patch_next_allocation(image, args.patch_next_allocation_out, args.patch_next_allocation)
    if args.block_state_out:
        if args.block_state_block is None or args.block_state is None:
            print("--block-state-out requires --block-state-block and --block-state", file=sys.stderr)
            return 2
        patch_block_state(
            image,
            args.block_state_out,
            args.block_state_block,
            args.block_state == "allocated",
            next_allocation=args.block_state_next_allocation,
            free_blocks=args.block_state_free_blocks,
        )
    if args.fork_patch_out:
        if args.fork_first_start is None:
            print("--fork-patch-out requires --fork-first-start", file=sys.stderr)
            return 2
        target = next((r for r in matches if r.record_type == ATTR_FORK_DATA), None)
        if target is None:
            print("no matching ATTR_FORK_DATA record to patch", file=sys.stderr)
            return 1
        patch_attr_fork_first_extent(
            image,
            target,
            args.fork_patch_out,
            args.fork_first_start,
            args.fork_first_count,
            logical_blocks=args.fork_logical_blocks,
            total_blocks=args.fork_total_blocks,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
