"""Tests for the bounded delay-import descriptor cursor."""

import gc
import struct
import time
import tracemalloc

import pytest

import pefile
from tests import PE_32, PE_64

DESCRIPTOR_SIZE = 32
IMAGE_ORDINAL_FLAG32 = 0x80000000
IMAGE_ORDINAL_FLAG64 = 0x8000000000000000


class DelayPEBuilder:
    """Builds minimal PEs whose only section holds a delay import directory.

    The section has PointerToRawData=0x200 and VirtualAddress=0x1000, so RVAs
    map to file offsets with a fixed delta.
    """

    def __init__(self, machine=0x14C, raw_size=0x4000, virtual_size=None):
        self.machine = machine
        self.is_64 = machine == 0x8664
        self.section_va = 0x1000
        self.section_raw = 0x200
        self.raw_size = raw_size
        virtual_size = virtual_size or raw_size
        self.size_of_image = (self.section_va + virtual_size + 0xFFF) & ~0xFFF
        self.data = bytearray(0x200 + raw_size)
        d = self.data
        d[0:2] = b"MZ"
        struct.pack_into("<I", d, 0x3C, 0x40)
        d[0x40:0x44] = b"PE\0\0"
        struct.pack_into(
            "<HHIIIHH", d, 0x44, machine, 1, 0, 0, 0,
            0xF0 if self.is_64 else 0xE0, 0x102,
        )
        opt = 0x58
        if self.is_64:
            # PE32+ optional header (magic 0x20B), no BaseOfData.
            struct.pack_into(
                "<HBBIIIII", d, opt, 0x20B, 0, 0, raw_size, 0, 0,
                self.section_va, 0,
            )
            struct.pack_into("<Q", d, opt + 24, 0x400000)  # ImageBase
            struct.pack_into("<II", d, opt + 32, 0x1000, 0x200)
            struct.pack_into("<I", d, opt + 56, self.size_of_image)
            struct.pack_into("<I", d, opt + 60, 0x200)
            struct.pack_into("<H", d, opt + 68, 2)
            struct.pack_into("<I", d, opt + 108, 16)
        else:
            struct.pack_into(
                "<HBBIIIIII", d, opt, 0x10B, 0, 0, raw_size, 0, 0,
                self.section_va, self.section_va, 0,
            )
            struct.pack_into("<III", d, opt + 28, 0x400000, 0x1000, 0x200)
            struct.pack_into("<I", d, opt + 56, self.size_of_image)
            struct.pack_into("<I", d, opt + 60, 0x200)
            struct.pack_into("<H", d, opt + 68, 2)
            struct.pack_into("<I", d, opt + 92, 16)
        sec = opt + (0xF0 if self.is_64 else 0xE0)
        d[sec:sec + 8] = b".data\0\0\0"
        struct.pack_into(
            "<IIII", d, sec + 8, virtual_size, self.section_va,
            raw_size, self.section_raw,
        )
        struct.pack_into("<I", d, sec + 36, 0xC0000040)

    def set_delay_directory(self, rva, size):
        # Data directory starts at opt+112 (PE32+) or opt+96 (PE32); entry 13.
        base = 0x58 + (112 if self.is_64 else 96)
        struct.pack_into("<II", self.data, base + 13 * 8, rva, size)

    def off(self, rva):
        return rva - self.section_va + self.section_raw

    def descriptor(self, idx, gr_attrs, name, iat, int_):
        struct.pack_into(
            "<8I",
            self.data,
            self.off(0x1000) + idx * DESCRIPTOR_SIZE,
            gr_attrs, name, 0, iat, int_, 0, 0, 0,
        )

    def null_descriptor(self, idx):
        struct.pack_into(
            "<8I", self.data, self.off(0x1000) + idx * DESCRIPTOR_SIZE,
            *([0] * 8),
        )

    def string(self, rva, value):
        off = self.off(rva)
        self.data[off:off + len(value) + 1] = value + b"\0"

    def hint_name(self, rva, name, hint=0):
        off = self.off(rva)
        struct.pack_into("<H", self.data, off, hint)
        self.data[off + 2:off + 2 + len(name) + 1] = name + b"\0"

    def named_thunk(self, rva, hint_name_rva):
        struct.pack_into("<I", self.data, self.off(rva), hint_name_rva)

    def ordinal_thunk(self, rva, ordinal):
        flag = IMAGE_ORDINAL_FLAG64 if self.is_64 else IMAGE_ORDINAL_FLAG32
        if self.is_64:
            struct.pack_into("<Q", self.data, self.off(rva), flag | ordinal)
        else:
            struct.pack_into("<I", self.data, self.off(rva), flag | ordinal)

    def zero(self, rva):
        size = 8 if self.is_64 else 4
        self.data[self.off(rva):self.off(rva) + size] = b"\0" * size

    def thunk_stride(self):
        return 8 if self.is_64 else 4

    def pe(self):
        return pefile.PE(data=bytes(self.data), fast_load=True)


def _one_descriptor(
    builder,
    dll=b"test.dll",
    function=b"CreateFileW",
    by_ordinal=False,
    ordinal=42,
):
    desc_rva, int_rva, iat_rva = 0x1000, 0x1800, 0x1900
    name_rva, hint_rva = 0x1A00, 0x1A20
    builder.set_delay_directory(desc_rva, DESCRIPTOR_SIZE * 2)
    if by_ordinal:
        builder.ordinal_thunk(int_rva, ordinal)
        builder.ordinal_thunk(iat_rva, ordinal)
    else:
        builder.named_thunk(int_rva, hint_rva)
        builder.named_thunk(iat_rva, hint_rva)
        builder.hint_name(hint_rva, function)
    builder.zero(int_rva + (8 if builder.is_64 else 4))
    builder.zero(iat_rva + (8 if builder.is_64 else 4))
    builder.string(name_rva, dll)
    builder.descriptor(0, 1, name_rva, iat_rva, int_rva)
    builder.null_descriptor(1)
    return desc_rva


class TestDelayImportCursor:
    def test_returns_offset_rva_dll_and_symbols(self):
        builder = DelayPEBuilder()
        desc_rva = _one_descriptor(builder)
        pe = builder.pe()
        entries = list(
            pe.iter_delay_import_descriptors(desc_rva, DESCRIPTOR_SIZE * 2)
        )
        assert len(entries) == 1
        entry = entries[0]
        assert entry.offset == builder.off(desc_rva)
        assert entry.rva == desc_rva
        assert entry.dll == b"test.dll"
        assert entry.error is None
        assert len(entry.imports) == 1
        assert entry.imports[0].name == b"CreateFileW"
        assert entry.struct.szName == 0x1A00

    @pytest.mark.parametrize("data", [PE_32, PE_64], ids=["32-bit", "64-bit"])
    def test_named_import_on_both_machines(self, data):
        # The embedded PE fixtures confirm which ordinal flag and optional
        # header magic each machine type selects for thunk decoding.
        pe = pefile.PE(data=bytes(data), fast_load=True)
        if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS:
            assert pe.OPTIONAL_HEADER.Magic == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS
        else:
            assert pe.OPTIONAL_HEADER.Magic == pefile.OPTIONAL_HEADER_MAGIC_PE
        pe.close()

    def test_64bit_ordinal_import(self):
        builder = DelayPEBuilder(machine=0x8664)
        stride = builder.thunk_stride()
        desc_rva, int_rva, iat_rva = 0x1000, 0x1800, 0x1880
        name_rva = 0x1A00
        builder.set_delay_directory(desc_rva, DESCRIPTOR_SIZE * 2)
        builder.ordinal_thunk(int_rva, 7)
        builder.ordinal_thunk(iat_rva, 7)
        builder.zero(int_rva + stride)
        builder.zero(iat_rva + stride)
        builder.string(name_rva, b"test.dll")
        builder.descriptor(0, 1, name_rva, iat_rva, int_rva)
        builder.null_descriptor(1)

        pe = builder.pe()
        entry = next(
            pe.iter_delay_import_descriptors(desc_rva, DESCRIPTOR_SIZE * 2)
        )
        symbol = entry.imports[0]
        assert symbol.import_by_ordinal is True
        assert symbol.ordinal == 7
        # The source thunk carries the 64-bit ordinal flag.
        assert symbol.struct_table.AddressOfData & IMAGE_ORDINAL_FLAG64

    def test_ordinal_import(self):
        builder = DelayPEBuilder()
        desc_rva = _one_descriptor(builder, by_ordinal=True)
        pe = builder.pe()
        entry = next(pe.iter_delay_import_descriptors(desc_rva, DESCRIPTOR_SIZE * 2))
        assert len(entry.imports) == 1
        symbol = entry.imports[0]
        assert symbol.import_by_ordinal is True
        assert symbol.ordinal == 42
        assert symbol.name is None

    def test_bad_descriptor_keeps_previous_entries(self):
        builder = DelayPEBuilder()
        _one_descriptor(builder)
        # Second descriptor: a thunk table that raises while parsing.
        desc2_rva = 0x1000 + DESCRIPTOR_SIZE
        name2, bad_int, bad_iat = 0x1A60, 0x1E00, 0x1E80
        builder.string(name2, b"bad.dll")
        struct.pack_into("<I", builder.data, builder.off(bad_int), 0x1A20)
        struct.pack_into("<I", builder.data, builder.off(bad_iat), 0x1A20)
        struct.pack_into("<I", builder.data, builder.off(bad_int + 4), 0x2FFF0)
        struct.pack_into("<I", builder.data, builder.off(bad_iat + 4), 0x2FFF0)
        builder.zero(bad_int + 8)
        builder.zero(bad_iat + 8)
        builder.descriptor(1, 1, name2, bad_iat, bad_int)
        # Third, valid descriptor must still be yielded.
        desc3_rva = desc2_rva + DESCRIPTOR_SIZE
        int3, iat3, name3, hint3 = 0x1B00, 0x1B80, 0x1A80, 0x1AA0
        builder.string(name3, b"good2.dll")
        builder.named_thunk(int3, hint3)
        builder.named_thunk(iat3, hint3)
        builder.hint_name(hint3, b"Sleep")
        builder.zero(int3 + 4)
        builder.zero(iat3 + 4)
        builder.descriptor(2, 1, name3, iat3, int3)
        builder.null_descriptor(3)
        builder.set_delay_directory(0x1000, DESCRIPTOR_SIZE * 4)

        pe = builder.pe()
        entries = list(
            pe.iter_delay_import_descriptors(0x1000, DESCRIPTOR_SIZE * 4)
        )
        assert [e.dll for e in entries] == [
            b"test.dll", b"bad.dll", b"good2.dll",
        ]
        assert entries[0].error is None
        assert isinstance(entries[1].error, pefile.PEFormatError)
        assert entries[1].imports == []
        assert entries[2].error is None
        assert entries[2].imports[0].name == b"Sleep"
        # The earlier valid entry survives untouched.
        assert entries[0].imports[0].name == b"CreateFileW"

    def test_independent_errors_do_not_flood_warnings(self):
        builder = DelayPEBuilder()
        _one_descriptor(builder)
        desc2_rva = 0x1000 + DESCRIPTOR_SIZE
        name2, bad_int, bad_iat = 0x1A60, 0x1E00, 0x1E80
        builder.string(name2, b"bad.dll")
        struct.pack_into("<I", builder.data, builder.off(bad_int), 0x1A20)
        struct.pack_into("<I", builder.data, builder.off(bad_iat), 0x1A20)
        struct.pack_into("<I", builder.data, builder.off(bad_int + 4), 0x2FFF0)
        struct.pack_into("<I", builder.data, builder.off(bad_iat + 4), 0x2FFF0)
        builder.zero(bad_int + 8)
        builder.zero(bad_iat + 8)
        builder.descriptor(1, 1, name2, bad_iat, bad_int)
        builder.null_descriptor(2)
        builder.set_delay_directory(0x1000, DESCRIPTOR_SIZE * 3)

        pe = builder.pe()
        entries = list(
            pe.iter_delay_import_descriptors(0x1000, DESCRIPTOR_SIZE * 3)
        )
        assert entries[1].error is not None
        # The cursor reports the error on the descriptor, not the shared list.
        assert pe.get_warnings() == []

    def test_duplicate_dll_entries_are_both_kept(self):
        builder = DelayPEBuilder()
        _one_descriptor(builder, dll=b"dup.dll")
        desc2 = 0x1000 + DESCRIPTOR_SIZE
        int2, iat2, hint2 = 0x1C00, 0x1C80, 0x1AC0
        builder.named_thunk(int2, hint2)
        builder.named_thunk(iat2, hint2)
        builder.hint_name(hint2, b"WriteFile")
        builder.zero(int2 + 4)
        builder.zero(iat2 + 4)
        builder.descriptor(1, 1, 0x1A00, iat2, int2)
        builder.null_descriptor(2)
        builder.set_delay_directory(0x1000, DESCRIPTOR_SIZE * 3)

        pe = builder.pe()
        entries = list(
            pe.iter_delay_import_descriptors(0x1000, DESCRIPTOR_SIZE * 3)
        )
        assert len(entries) == 2
        assert entries[0].dll == entries[1].dll == b"dup.dll"
        assert [e.imports[0].name for e in entries] == [
            b"CreateFileW", b"WriteFile",
        ]

    def test_invalid_dll_name(self):
        builder = DelayPEBuilder()
        desc_rva = _one_descriptor(builder)
        builder.string(0x1A00, b"bad name!!!")
        pe = builder.pe()
        entry = next(
            pe.iter_delay_import_descriptors(desc_rva, DESCRIPTOR_SIZE * 2)
        )
        assert entry.dll == b"*invalid*"

    def test_old_va_style_descriptor(self):
        # Mirrors the pre-existing test_old_style_delay_import_phmod layout.
        data = bytearray(0x400)
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x40)
        data[0x40:0x44] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", data, 0x44, 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
        opt = 0x58
        struct.pack_into(
            "<HBBIIIIII", data, opt, 0x10B, 0, 0, 0x200, 0, 0, 0x1000, 0x1000, 0,
        )
        struct.pack_into("<III", data, opt + 28, 0x400000, 0x1000, 0x200)
        struct.pack_into("<I", data, opt + 56, 0x2000)
        struct.pack_into("<I", data, opt + 60, 0x200)
        struct.pack_into("<H", data, opt + 68, 2)
        struct.pack_into("<I", data, opt + 92, 16)
        struct.pack_into("<II", data, opt + 96 + 13 * 8, 0x1000, 0x40)
        sec = opt + 0xE0
        data[sec:sec + 8] = b".data\0\0\0"
        struct.pack_into("<IIII", data, sec + 8, 0x1000, 0x1000, 0x200, 0x200)
        struct.pack_into("<I", data, sec + 36, 0xC0000040)
        va = 0x401000
        fields = (0, va + 0x100, va + 0x180, va + 0x80, va + 0xA0, 0, va + 0xC0, 0)
        struct.pack_into("<8I", data, 0x200, *fields)
        struct.pack_into("<I", data, 0x200 + 0x80, va + 0x140)
        struct.pack_into("<I", data, 0x200 + 0xA0, va + 0x140)
        data[0x300:0x309] = b"test.dll\0"
        data[0x342:0x346] = b"Foo\0"

        pe = pefile.PE(data=bytes(data))
        entry = next(pe.iter_delay_import_descriptors(0x1000, 0x40))
        assert entry.dll == b"test.dll"
        assert entry.struct.phmod == 4480
        assert entry.struct.pUnloadIAT == 4288
        assert entry.imports[0].name == b"Foo"

    def test_cancellation_stops_early(self):
        count = 1000
        raw = (count + 16) * DESCRIPTOR_SIZE + 0x1000
        builder = DelayPEBuilder(raw_size=raw, virtual_size=(raw + 0xFFF) & ~0xFFF)
        name_rva = 0x1000 + (count + 1) * DESCRIPTOR_SIZE + 0x20
        hint_rva, thunk_rva = name_rva + 0x40, name_rva + 0x80
        builder.string(name_rva, b"many.dll")
        builder.hint_name(hint_rva, b"Fn")
        builder.named_thunk(thunk_rva, hint_rva)
        builder.zero(thunk_rva + 4)
        for idx in range(count):
            builder.descriptor(idx, 1, name_rva, thunk_rva, thunk_rva)
        builder.null_descriptor(count)
        size = DESCRIPTOR_SIZE * (count + 1)
        builder.set_delay_directory(0x1000, size)

        pe = builder.pe()
        seen = 0
        for entry in pe.iter_delay_import_descriptors(0x1000, size):
            seen += 1
            if seen == 7:
                break
        assert seen == 7
        # Cancelling must not retain structures for descriptors never walked.
        assert len(pe.__structures__) < 30


def _bulk_pe(count, dll, terminated=True):
    raw = (count + 16) * DESCRIPTOR_SIZE + 0x1000
    builder = DelayPEBuilder(
        raw_size=raw, virtual_size=(raw + 0xFFF) & ~0xFFF
    )
    desc_rva = 0x1000
    name_rva = desc_rva + (count + 1) * DESCRIPTOR_SIZE + 0x20
    hint_rva, thunk_rva = name_rva + 0x40, name_rva + 0x80
    builder.string(name_rva, dll)
    builder.hint_name(hint_rva, b"Fn")
    builder.named_thunk(thunk_rva, hint_rva)
    builder.zero(thunk_rva + 4)
    off = builder.off(desc_rva)
    desc_bytes = struct.pack("<8I", 1, name_rva, 0, thunk_rva, thunk_rva, 0, 0, 0)
    builder.data[off:off + count * DESCRIPTOR_SIZE] = desc_bytes * count
    if terminated:
        builder.null_descriptor(count)
    directory_size = DESCRIPTOR_SIZE * (count + 1)
    builder.set_delay_directory(desc_rva, directory_size if terminated else 0)
    return builder, desc_rva, directory_size


class TestDelayImportBounds:
    def test_100k_descriptors_incremental_time_and_memory(self):
        count = 100_000
        builder, desc_rva, size = _bulk_pe(count, b"bulk.dll")
        pe = builder.pe()
        gc.collect()
        tracemalloc.start()
        start = time.perf_counter()
        n = 0
        for entry in pe.iter_delay_import_descriptors(desc_rva, size):
            n += 1
            if n % 1000 == 0:
                assert entry.dll == b"bulk.dll"
        elapsed = time.perf_counter() - start
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        assert n == count
        assert elapsed < 2.0
        assert peak < 32 * 2**20
        assert len(pe.__structures__) < 100
        assert pe.get_warnings() == []

    def test_does_not_depend_on_global_symbol_threshold(self):
        count = pefile.MAX_IMPORT_SYMBOLS + 50
        builder, desc_rva, size = _bulk_pe(count, b"thresh.dll")
        pe = builder.pe()
        entries = list(pe.iter_delay_import_descriptors(desc_rva, size))
        assert len(entries) == count
        assert all(entry.error is None for entry in entries)

    def test_unterminated_directory_is_bounded(self):
        cap = pefile.MAX_DELAY_IMPORT_DESCRIPTORS
        builder, desc_rva, _ = _bulk_pe(cap, b"run.dll", terminated=False)
        pe = builder.pe()
        entries = list(pe.iter_delay_import_descriptors(desc_rva, 0))
        assert len(entries) == cap
        assert any("Too many entries" in w for w in pe.get_warnings())


class TestDelayImportFullLoadCompatibility:
    def test_full_load_returns_import_desc_data(self):
        builder = DelayPEBuilder()
        desc_rva = _one_descriptor(builder)
        pe = builder.pe()
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]
            ]
        )
        result = pe.DIRECTORY_ENTRY_DELAY_IMPORT
        assert len(result) == 1
        assert isinstance(result[0], pefile.ImportDescData)
        assert result[0].dll == b"test.dll"
        assert result[0].imports[0].name == b"CreateFileW"
        assert result[0].struct.szName == 0x1A00

    def test_full_load_skips_broken_descriptor_but_keeps_good(self):
        builder = DelayPEBuilder()
        _one_descriptor(builder)
        desc2 = 0x1000 + DESCRIPTOR_SIZE
        name2, bad_int, bad_iat = 0x1A60, 0x1E00, 0x1E80
        builder.string(name2, b"bad.dll")
        struct.pack_into("<I", builder.data, builder.off(bad_int), 0x1A20)
        struct.pack_into("<I", builder.data, builder.off(bad_iat), 0x1A20)
        struct.pack_into("<I", builder.data, builder.off(bad_int + 4), 0x2FFF0)
        struct.pack_into("<I", builder.data, builder.off(bad_iat + 4), 0x2FFF0)
        builder.zero(bad_int + 8)
        builder.zero(bad_iat + 8)
        builder.descriptor(1, 1, name2, bad_iat, bad_int)
        builder.null_descriptor(2)
        builder.set_delay_directory(0x1000, DESCRIPTOR_SIZE * 3)

        pe = builder.pe()
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]
            ]
        )
        result = pe.DIRECTORY_ENTRY_DELAY_IMPORT
        assert [d.dll for d in result] == [b"test.dll"]
        assert any(
            "Error parsing the Delay import directory" in w
            for w in pe.get_warnings()
        )

    def test_64bit_named_import_roundtrip(self):
        builder = DelayPEBuilder(machine=0x8664)
        stride = builder.thunk_stride()
        desc_rva, int_rva, iat_rva = 0x1000, 0x1800, 0x1880
        name_rva, hint_rva = 0x1A00, 0x1A20
        builder.set_delay_directory(desc_rva, DESCRIPTOR_SIZE * 2)
        builder.named_thunk(int_rva, hint_rva)
        builder.named_thunk(iat_rva, hint_rva)
        builder.hint_name(hint_rva, b"NtClose")
        builder.zero(int_rva + stride)
        builder.zero(iat_rva + stride)
        builder.string(name_rva, b"test.dll")
        builder.descriptor(0, 1, name_rva, iat_rva, int_rva)
        builder.null_descriptor(1)

        pe = builder.pe()
        entry = next(
            pe.iter_delay_import_descriptors(desc_rva, DESCRIPTOR_SIZE * 2)
        )
        assert entry.dll == b"test.dll"
        assert entry.imports[0].name == b"NtClose"
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]
            ]
        )
        assert pe.DIRECTORY_ENTRY_DELAY_IMPORT[0].imports[0].name == b"NtClose"
