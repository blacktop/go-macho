// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package macho

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/blacktop/go-dwarf"
	"github.com/blacktop/go-macho/internal/obscuretestdata"
	cstypes "github.com/blacktop/go-macho/pkg/codesign/types"
	"github.com/blacktop/go-macho/pkg/trie"
	"github.com/blacktop/go-macho/types"
)

type fileTest struct {
	file        string
	hdr         types.FileHeader
	loads       []any
	sections    []*types.SectionHeader
	relocations map[string][]types.Reloc
}

var fileTests = []fileTest{
	{
		"internal/testdata/gcc-386-darwin-exec.base64",
		types.FileHeader{Magic: 0xfeedface, CPU: types.CPUI386, SubCPU: 0x3, Type: 0x2, NCommands: 0xc, SizeCommands: 0x3c0, Flags: 0x85, Reserved: 0x1},
		[]any{
			&SegmentHeader{types.LC_SEGMENT, 0x38, "__PAGEZERO", 0x0, 0x1000, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0},
			&SegmentHeader{types.LC_SEGMENT, 0xc0, "__TEXT", 0x1000, 0x1000, 0x0, 0x1000, 0x7, 0x5, 0x2, 0x0, 0},
			&SegmentHeader{types.LC_SEGMENT, 0xc0, "__DATA", 0x2000, 0x1000, 0x1000, 0x1000, 0x7, 0x3, 0x2, 0x0, 0x2},
			&SegmentHeader{types.LC_SEGMENT, 0x7c, "__IMPORT", 0x3000, 0x1000, 0x2000, 0x1000, 0x7, 0x7, 0x1, 0x0, 0x4},
			&SegmentHeader{types.LC_SEGMENT, 0x38, "__LINKEDIT", 0x4000, 0x1000, 0x3000, 0x12c, 0x7, 0x1, 0x0, 0x0, 0x5},
			nil, // LC_SYMTAB
			nil, // LC_DYSYMTAB
			nil, // LC_LOAD_DYLINKER
			nil, // LC_UUID
			nil, // LC_UNIXTHREAD
			&LoadDylib{Dylib{LoadBytes: LoadBytes(nil), DylibCmd: types.DylibCmd{LoadCmd: 0xc, Len: 0x34, NameOffset: 0x18, Timestamp: 0x2, CurrentVersion: types.Version(0x10000), CompatVersion: types.Version(0x10000)}, Name: "/usr/lib/libgcc_s.1.dylib"}},
			&LoadDylib{Dylib{LoadBytes: LoadBytes(nil), DylibCmd: types.DylibCmd{LoadCmd: 0xc, Len: 0x34, NameOffset: 0x18, Timestamp: 0x2, CurrentVersion: types.Version(0x6f0104), CompatVersion: types.Version(0x10000)}, Name: "/usr/lib/libSystem.B.dylib"}},
		},
		[]*types.SectionHeader{
			{Name: "__text", Seg: "__TEXT", Addr: 0x1f68, Size: 0x88, Offset: 0xf68, Align: 0x2, Reloff: 0x0, Nreloc: 0x0, Flags: 0x80000400, Reserved1: 0x0, Reserved2: 0x0, Reserved3: 0x0, Type: 0x20},
			{Name: "__cstring", Seg: "__TEXT", Addr: 0x1ff0, Size: 0xd, Offset: 0xff0, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x2, Reserved1: 0x0, Reserved2: 0x0, Reserved3: 0x0, Type: 0x20},
			{Name: "__data", Seg: "__DATA", Addr: 0x2000, Size: 0x14, Offset: 0x1000, Align: 0x2, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0x0, Reserved2: 0x0, Reserved3: 0x0, Type: 0x20},
			{Name: "__dyld", Seg: "__DATA", Addr: 0x2014, Size: 0x1c, Offset: 0x1014, Align: 0x2, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0x0, Reserved2: 0x0, Reserved3: 0x0, Type: 0x20},
			{Name: "__jump_table", Seg: "__IMPORT", Addr: 0x3000, Size: 0xa, Offset: 0x2000, Align: 0x6, Reloff: 0x0, Nreloc: 0x0, Flags: 0x4000008, Reserved1: 0x0, Reserved2: 0x5, Reserved3: 0x0, Type: 0x20}},

		nil,
	},
	{
		"internal/testdata/gcc-amd64-darwin-exec.base64",
		types.FileHeader{Magic: 0xfeedfacf, CPU: types.CPUAmd64, SubCPU: 0x80000003, Type: 0x2, NCommands: 0xb, SizeCommands: 0x568, Flags: 0x85, Reserved: 0x0},
		[]any{
			&SegmentHeader{types.LC_SEGMENT_64, 0x48, "__PAGEZERO", 0x0, 0x100000000, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0},
			&SegmentHeader{types.LC_SEGMENT_64, 0x1d8, "__TEXT", 0x100000000, 0x1000, 0x0, 0x1000, 0x7, 0x5, 0x5, 0x0, 0},
			&SegmentHeader{LoadCmd: 0x19, Len: 0x138, Name: "__DATA", Addr: 0x100001000, Memsz: 0x1000, Offset: 0x1000, Filesz: 0x1000, Maxprot: 7, Prot: 3, Nsect: 0x3, Flag: 0x0, Firstsect: 0x5},
			&SegmentHeader{LoadCmd: 0x19, Len: 0x48, Name: "__LINKEDIT", Addr: 0x100002000, Memsz: 0x1000, Offset: 0x2000, Filesz: 0x140, Maxprot: 7, Prot: 1, Nsect: 0x0, Flag: 0x0, Firstsect: 0x8},
			nil, // LC_SYMTAB
			nil, // LC_DYSYMTAB
			nil, // LC_LOAD_DYLINKER
			nil, // LC_UUID
			nil, // LC_UNIXTHREAD
			&LoadDylib{Dylib{LoadBytes: LoadBytes(nil), DylibCmd: types.DylibCmd{LoadCmd: 0xc, Len: 0x38, NameOffset: 0x18, Timestamp: 0x2, CurrentVersion: types.Version(0x10000), CompatVersion: types.Version(0x10000)}, Name: "/usr/lib/libgcc_s.1.dylib"}},
			&LoadDylib{Dylib{LoadBytes: LoadBytes(nil), DylibCmd: types.DylibCmd{LoadCmd: 0xc, Len: 0x38, NameOffset: 0x18, Timestamp: 0x2, CurrentVersion: types.Version(0x6f0104), CompatVersion: types.Version(0x10000)}, Name: "/usr/lib/libSystem.B.dylib"}},
		},
		[]*types.SectionHeader{
			{Name: "__text", Seg: "__TEXT", Addr: 0x100000f14, Size: 0x6d, Offset: 0xf14, Align: 0x2, Reloff: 0x0, Nreloc: 0x0, Flags: 0x80000400, Reserved1: 0x0, Reserved2: 0x0, Reserved3: 0x0, Type: 0x40},
			{Name: "__symbol_stub1", Seg: "__TEXT", Addr: 0x100000f81, Size: 0xc, Offset: 0xf81, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x80000408, Reserved1: 0x0, Reserved2: 0x6, Reserved3: 0x0, Type: 0x40},
			{Name: "__stub_helper", Seg: "__TEXT", Addr: 0x100000f90, Size: 0x18, Offset: 0xf90, Align: 0x2, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__cstring", Seg: "__TEXT", Addr: 0x100000fa8, Size: 0xd, Offset: 0xfa8, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x2, Reserved1: 0x0, Reserved2: 0x0, Reserved3: 0x0, Type: 0x40},
			{Name: "__eh_frame", Seg: "__TEXT", Addr: 0x100000fb8, Size: 0x48, Offset: 0xfb8, Align: 0x3, Reloff: 0x0, Nreloc: 0x0, Flags: 0x6000000b, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__data", Seg: "__DATA", Addr: 0x100001000, Size: 0x1c, Offset: 0x1000, Align: 0x3, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__dyld", Seg: "__DATA", Addr: 0x100001020, Size: 0x38, Offset: 0x1020, Align: 0x3, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0x0, Reserved2: 0x0, Reserved3: 0x0, Type: 0x40},
			{Name: "__la_symbol_ptr", Seg: "__DATA", Addr: 0x100001058, Size: 0x10, Offset: 0x1058, Align: 0x2, Reloff: 0x0, Nreloc: 0x0, Flags: 0x7, Reserved1: 0x2, Reserved2: 0x0, Reserved3: 0x0, Type: 0x40}},
		nil,
	},
	{
		"internal/testdata/gcc-amd64-darwin-exec-debug.base64",
		types.FileHeader{Magic: 0xfeedfacf, CPU: types.CPUAmd64, SubCPU: 0x80000003, Type: 0xa, NCommands: 0x4, SizeCommands: 0x5a0, Flags: 0, Reserved: 0x0},
		[]any{
			nil, // LC_UUID
			&SegmentHeader{LoadCmd: 0x19, Len: 0x1d8, Name: "__TEXT", Addr: 0x100000000, Memsz: 0x1000, Offset: 0x0, Filesz: 0x0, Maxprot: 7, Prot: 5, Nsect: 0x5, Flag: 0x0, Firstsect: 0x0},
			&SegmentHeader{LoadCmd: 0x19, Len: 0x138, Name: "__DATA", Addr: 0x100001000, Memsz: 0x1000, Offset: 0x0, Filesz: 0x0, Maxprot: 7, Prot: 3, Nsect: 0x3, Flag: 0x0, Firstsect: 0x5},
			&SegmentHeader{LoadCmd: 0x19, Len: 0x278, Name: "__DWARF", Addr: 0x100002000, Memsz: 0x1000, Offset: 0x1000, Filesz: 0x1bc, Maxprot: 7, Prot: 3, Nsect: 0x7, Flag: 0x0, Firstsect: 0x8},
		},
		[]*types.SectionHeader{
			{Name: "__text", Seg: "__TEXT", Addr: 0x100000f14, Size: 0x0, Offset: 0x0, Align: 0x2, Reloff: 0x0, Nreloc: 0x0, Flags: 0x80000400, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__symbol_stub1", Seg: "__TEXT", Addr: 0x100000f81, Size: 0x0, Offset: 0x0, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x80000408, Reserved1: 0x0, Reserved2: 0x6, Reserved3: 0x0, Type: 0x40},
			{Name: "__stub_helper", Seg: "__TEXT", Addr: 0x100000f90, Size: 0x0, Offset: 0x0, Align: 0x2, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__cstring", Seg: "__TEXT", Addr: 0x100000fa8, Size: 0x0, Offset: 0x0, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x2, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__eh_frame", Seg: "__TEXT", Addr: 0x100000fb8, Size: 0x0, Offset: 0x0, Align: 0x3, Reloff: 0x0, Nreloc: 0x0, Flags: 0x6000000b, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__data", Seg: "__DATA", Addr: 0x100001000, Size: 0x0, Offset: 0x0, Align: 0x3, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__dyld", Seg: "__DATA", Addr: 0x100001020, Size: 0x0, Offset: 0x0, Align: 0x3, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__la_symbol_ptr", Seg: "__DATA", Addr: 0x100001058, Size: 0x0, Offset: 0x0, Align: 0x2, Reloff: 0x0, Nreloc: 0x0, Flags: 0x7, Reserved1: 0x2, Reserved2: 0x0, Reserved3: 0x0, Type: 0x40},
			{Name: "__debug_abbrev", Seg: "__DWARF", Addr: 0x100002000, Size: 0x36, Offset: 0x1000, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__debug_aranges", Seg: "__DWARF", Addr: 0x100002036, Size: 0x30, Offset: 0x1036, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__debug_frame", Seg: "__DWARF", Addr: 0x100002066, Size: 0x40, Offset: 0x1066, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__debug_info", Seg: "__DWARF", Addr: 0x1000020a6, Size: 0x54, Offset: 0x10a6, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__debug_line", Seg: "__DWARF", Addr: 0x1000020fa, Size: 0x47, Offset: 0x10fa, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__debug_pubnames", Seg: "__DWARF", Addr: 0x100002141, Size: 0x1b, Offset: 0x1141, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
			{Name: "__debug_str", Seg: "__DWARF", Addr: 0x10000215c, Size: 0x60, Offset: 0x115c, Align: 0x0, Reloff: 0x0, Nreloc: 0x0, Flags: 0x0, Reserved1: 0, Reserved2: 0, Reserved3: 0, Type: 0x40},
		},
		nil,
	},
	{
		"internal/testdata/clang-386-darwin-exec-with-rpath.base64",
		types.FileHeader{Magic: 0xfeedface, CPU: types.CPUI386, SubCPU: 0x3, Type: 0x2, NCommands: 0x10, SizeCommands: 0x42c, Flags: 0x1200085, Reserved: 0x1},
		[]any{
			nil, // LC_SEGMENT
			nil, // LC_SEGMENT
			nil, // LC_SEGMENT
			nil, // LC_SEGMENT
			nil, // LC_DYLD_INFO_ONLY
			nil, // LC_SYMTAB
			nil, // LC_DYSYMTAB
			nil, // LC_LOAD_DYLINKER
			nil, // LC_UUID
			nil, // LC_VERSION_MIN_MACOSX
			nil, // LC_SOURCE_VERSION
			nil, // LC_MAIN
			nil, // LC_LOAD_DYLIB
			&Rpath{LoadBytes: LoadBytes(nil), RpathCmd: types.RpathCmd{LoadCmd: 0x8000001c, Len: 0x18, PathOffset: 0xc}, Path: "/my/rpath"},
			nil, // LC_FUNCTION_STARTS
			nil, // LC_DATA_IN_CODE
		},
		nil,
		nil,
	},
	{
		"internal/testdata/clang-amd64-darwin-exec-with-rpath.base64",
		types.FileHeader{Magic: 0xfeedfacf, CPU: types.CPUAmd64, SubCPU: 0x80000003, Type: 0x2, NCommands: 0x10, SizeCommands: 0x4c8, Flags: 0x200085, Reserved: 0x0},
		[]any{
			nil, // LC_SEGMENT
			nil, // LC_SEGMENT
			nil, // LC_SEGMENT
			nil, // LC_SEGMENT
			nil, // LC_DYLD_INFO_ONLY
			nil, // LC_SYMTAB
			nil, // LC_DYSYMTAB
			nil, // LC_LOAD_DYLINKER
			nil, // LC_UUID
			nil, // LC_VERSION_MIN_MACOSX
			nil, // LC_SOURCE_VERSION
			nil, // LC_MAIN
			nil, // LC_LOAD_DYLIB
			&Rpath{LoadBytes: LoadBytes(nil), RpathCmd: types.RpathCmd{LoadCmd: 0x8000001c, Len: 0x18, PathOffset: 0xc}, Path: "/my/rpath"},
			nil, // LC_FUNCTION_STARTS
			nil, // LC_DATA_IN_CODE
		},
		nil,
		nil,
	},
	{
		"internal/testdata/clang-386-darwin.obj.base64",
		types.FileHeader{Magic: 0xfeedface, CPU: types.CPUI386, SubCPU: 0x3, Type: 0x1, NCommands: 0x4, SizeCommands: 0x138, Flags: 0x2000, Reserved: 0x1},
		nil,
		nil,
		map[string][]types.Reloc{
			"__text": {
				{
					Addr:      0x1d,
					Type:      uint8(types.GENERIC_RELOC_VANILLA),
					Len:       2,
					Pcrel:     true,
					Extern:    true,
					Value:     1,
					Scattered: false,
				},
				{
					Addr:      0xe,
					Type:      uint8(types.GENERIC_RELOC_LOCAL_SECTDIFF),
					Len:       2,
					Pcrel:     false,
					Value:     0x2d,
					Scattered: true,
				},
				{
					Addr:      0x0,
					Type:      uint8(types.GENERIC_RELOC_PAIR),
					Len:       2,
					Pcrel:     false,
					Value:     0xb,
					Scattered: true,
				},
			},
		},
	},
	{
		"internal/testdata/clang-amd64-darwin.obj.base64",
		types.FileHeader{Magic: 0xfeedfacf, CPU: types.CPUAmd64, SubCPU: 0x3, Type: 0x1, NCommands: 0x4, SizeCommands: 0x200, Flags: 0x2000, Reserved: 0x0},
		nil,
		nil,
		map[string][]types.Reloc{
			"__text": {
				{
					Addr:   0x19,
					Type:   uint8(types.X86_64_RELOC_BRANCH),
					Len:    2,
					Pcrel:  true,
					Extern: true,
					Value:  1,
				},
				{
					Addr:   0xb,
					Type:   uint8(types.X86_64_RELOC_SIGNED),
					Len:    2,
					Pcrel:  true,
					Extern: false,
					Value:  2,
				},
			},
			"__compact_unwind": {
				{
					Addr:   0x0,
					Type:   uint8(types.X86_64_RELOC_UNSIGNED),
					Len:    3,
					Pcrel:  false,
					Extern: false,
					Value:  1,
				},
			},
		},
	},
}

func readerAtFromObscured(name string) (io.ReaderAt, error) {
	b, err := obscuretestdata.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(b), nil
}

func openObscured(name string) (*File, error) {
	ra, err := readerAtFromObscured(name)
	if err != nil {
		return nil, err
	}
	ff, err := NewFile(ra)
	if err != nil {
		return nil, err
	}
	return ff, nil
}

func openFatObscured(name string) (*FatFile, error) {
	ra, err := readerAtFromObscured(name)
	if err != nil {
		return nil, err
	}
	ff, err := NewFatFile(ra)
	if err != nil {
		return nil, err
	}
	return ff, nil
}

func newSyntheticDyldInfoOnlyFile(rawPointer uint64, pointerAddr uint64, resolvedPointer uint64) *File {
	data := make([]byte, 0x40)
	binary.LittleEndian.PutUint64(data[0x10:0x18], rawPointer)

	f := &File{
		FileTOC: FileTOC{
			FileHeader: types.FileHeader{
				Magic: types.Magic64,
				Type:  types.MH_EXECUTE,
			},
			Loads: loads{
				&Segment{
					SegmentHeader: SegmentHeader{
						LoadCmd: types.LC_SEGMENT_64,
						Name:    "__TEXT",
						Addr:    0x100000000,
						Memsz:   0x2000,
						Offset:  0,
						Filesz:  uint64(len(data)),
					},
				},
				&DyldInfoOnly{},
			},
		},
	}
	f.ByteOrder = binary.LittleEndian

	f.vma = &types.VMAddrConverter{
		Converter:    f.convertToVMAddr,
		VMAddr2Offet: f.getOffset,
		Offet2VMAddr: f.getVMAddress,
	}
	reader := types.NewCustomSectionReader(bytes.NewReader(data), f.vma, 0, int64(len(data)))
	f.sr = reader
	f.cr = reader

	f.dyldInfoCacheBuilt = true
	f.dyldInfoRebaseValues = map[uint64]struct{}{
		rawPointer: {},
	}
	f.dyldInfoRebaseTargets = map[uint64]uint64{
		pointerAddr: resolvedPointer,
	}

	return f
}

func TestAddrResolvable(t *testing.T) {
	f := &File{
		FileTOC: FileTOC{
			FileHeader: types.FileHeader{Magic: types.Magic64, Type: types.MH_EXECUTE},
			Loads: loads{
				&Segment{SegmentHeader: SegmentHeader{
					LoadCmd: types.LC_SEGMENT_64,
					Name:    "__TEXT",
					Addr:    0x100000000,
					Memsz:   0x4000,
					Offset:  0,
					Filesz:  0x4000,
				}},
			},
		},
	}
	f.ByteOrder = binary.LittleEndian
	f.vma = &types.VMAddrConverter{
		Converter:    f.convertToVMAddr,
		VMAddr2Offet: f.getOffset,
		Offet2VMAddr: f.getVMAddress,
	}
	f.cr = types.NewCustomSectionReader(bytes.NewReader(make([]byte, 0x4000)), f.vma, 0, 0x4000)

	tests := []struct {
		name string
		addr uint64
		want bool
	}{
		{"zero", 0, false},
		{"segment start", 0x100000000, true},
		{"inside segment", 0x100002000, true},
		{"last byte", 0x100003fff, true},
		{"one past end", 0x100004000, false},
		{"cross-image address", 0x1ec4d3d08, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := f.addrResolvable(tt.addr); got != tt.want {
				t.Fatalf("addrResolvable(%#x) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}

	const cacheOnlyAddr = 0x1ec4d3d08
	if _, err := f.vma.GetOffset(cacheOnlyAddr); err == nil {
		t.Fatalf("test setup: cache-only address %#x unexpectedly resolves through image VM converter", cacheOnlyAddr)
	}

	f.cr = &recordingCacheReader{
		addrBase: cacheOnlyAddr,
		addrData: []byte{0xaa},
	}
	f.customAddressReader = true
	if got := f.addrResolvable(cacheOnlyAddr); !got {
		t.Fatalf("addrResolvable(%#x) = false, want true through active cache reader", cacheOnlyAddr)
	}
}

func fileBackingMachO(t *testing.T, segment types.Segment64, sections ...types.Section64) []byte {
	t.Helper()
	segment.LoadCmd = types.LC_SEGMENT_64
	segment.Len = uint32(binary.Size(segment) + len(sections)*binary.Size(types.Section64{}))
	segment.Nsect = uint32(len(sections))
	copy(segment.Name[:], "__DATA")
	linkedit := types.Segment64{
		LoadCmd: types.LC_SEGMENT_64,
		Len:     uint32(binary.Size(types.Segment64{})),
		Addr:    0x5000,
		Memsz:   0x400,
		Offset:  0x400,
		Filesz:  0x400,
	}
	copy(linkedit.Name[:], "__LINKEDIT")
	header := types.FileHeader{
		Magic:        types.Magic64,
		CPU:          types.CPUArm64,
		Type:         types.MH_DYLIB,
		NCommands:    2,
		SizeCommands: segment.Len + linkedit.Len,
	}
	data := bytes.Repeat([]byte{0xff}, 0x800)
	headerSize := header.Put(data, binary.LittleEndian)
	var commands bytes.Buffer
	if err := binary.Write(&commands, binary.LittleEndian, segment); err != nil {
		t.Fatal(err)
	}
	for _, section := range sections {
		if err := binary.Write(&commands, binary.LittleEndian, section); err != nil {
			t.Fatal(err)
		}
	}
	if err := binary.Write(&commands, binary.LittleEndian, linkedit); err != nil {
		t.Fatal(err)
	}
	copy(data[headerSize:], commands.Bytes())
	return data
}

func TestGetOffsetBounds(t *testing.T) {
	for _, tc := range []struct {
		name    string
		segment types.Segment64
		addr    uint64
		want    uint64
		wantErr bool
	}{
		{
			name:    "BSS remains mapped",
			segment: types.Segment64{Addr: 0x1000, Memsz: 0x1000, Offset: 0x200, Filesz: 0x200},
			addr:    0x1300,
			want:    0x500,
		},
		{
			name:    "wrapping VM end",
			segment: types.Segment64{Addr: ^uint64(0) - 0xf, Memsz: 0x20, Offset: 0x200, Filesz: 0x20},
			addr:    ^uint64(0),
			want:    0x20f,
		},
		{
			name:    "wrapped file offset",
			segment: types.Segment64{Addr: 0x1000, Memsz: ^uint64(0) - 0x1000, Offset: 1<<63 - 1, Filesz: 1},
			addr:    0x8000000000001581,
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := fileBackingMachO(t, tc.segment)
			copy(data[0x580:], "ALIAS!!!")
			f, err := NewFile(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			got, err := f.GetOffset(tc.addr)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("GetOffset(%#x) = %#x without an error", tc.addr, got)
				}
				var buf [8]byte
				if n, err := f.ReadAtAddr(buf[:], tc.addr); n != 0 || err == nil {
					t.Fatalf("ReadAtAddr(%#x) = %d, %v; want no wrapped read", tc.addr, n, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("GetOffset(%#x) = %#x, %v; want %#x", tc.addr, got, err, tc.want)
			}
		})
	}
}

func TestFileBackingRanges(t *testing.T) {
	f := new(File)
	if got := f.fileDataSize(0, 0); got != 0 {
		t.Fatalf("zero-size backing = %d", got)
	}
	if err := f.checkFileData(0, 0); err != nil {
		t.Fatalf("empty range: %v", err)
	}
	f.customAddressReader = true
	if err := f.checkFileData(^uint64(0), 2); err == nil {
		t.Fatal("configured reader accepted a wrapping range")
	}
}

func TestConvertToVMAddrDyldInfoOnlyRebaseValue(t *testing.T) {
	const (
		raw      = uint64(0xfa0)
		expected = uint64(0x100000fa0)
	)

	mf := newSyntheticDyldInfoOnlyFile(raw, 0x100000010, expected)

	if !mf.HasDyldInfoOnly() || mf.HasDyldChainedFixups() {
		t.Fatalf("expected dyld-info-only binary without chained fixups")
	}

	if got := mf.convertToVMAddr(raw); got != expected {
		t.Fatalf("convertToVMAddr(%#x) = %#x, want %#x", raw, got, expected)
	}
	if got := mf.SlidePointer(raw); got != expected {
		t.Fatalf("SlidePointer(%#x) = %#x, want %#x", raw, got, expected)
	}
}

func TestGetSlidPointerAtAddressDyldInfoOnlyRebase(t *testing.T) {
	const (
		addr     = uint64(0x100000010)
		raw      = uint64(0xfa0)
		expected = uint64(0x100000fa0)
	)

	mf := newSyntheticDyldInfoOnlyFile(raw, addr, expected)

	got, err := mf.GetSlidPointerAtAddress(addr)
	if err != nil {
		t.Fatalf("GetSlidPointerAtAddress(%#x) error = %v", addr, err)
	}
	if got != expected {
		t.Fatalf("GetSlidPointerAtAddress(%#x) = %#x, want %#x", addr, got, expected)
	}
}

func TestBuildDyldInfoFixupsCacheKeepsFirstBindForAddress(t *testing.T) {
	const addr = uint64(0x100000010)

	mf := newSyntheticDyldInfoOnlyFile(0, addr, 0)
	mf.dyldInfoCacheBuilt = false
	mf.rebasesDone = true
	mf.rebases = nil
	mf.binds = types.Binds{
		{
			Name:      "_first_symbol",
			Dylib:     "libSystem.B.dylib",
			Start:     addr,
			SegOffset: 0,
		},
		{
			Name:      "_second_symbol",
			Dylib:     "libSystem.B.dylib",
			Start:     addr,
			SegOffset: 0,
		},
	}

	if err := mf.buildDyldInfoFixupsCache(); err != nil {
		t.Fatalf("buildDyldInfoFixupsCache() error = %v", err)
	}

	got, ok := mf.dyldInfoBindsByAddr[addr]
	if !ok {
		t.Fatalf("expected bind cache entry for %#x", addr)
	}
	if got.Name != "_first_symbol" {
		t.Fatalf("bind cache chose %q, want %q", got.Name, "_first_symbol")
	}
}

func TestConvertToVMAddrDyldInfoOnlyDoesNotNormalizeUnknownValue(t *testing.T) {
	const (
		rebaseRaw = uint64(0xfa0)
		addr      = uint64(0x100000010)
		unknown   = uint64(0xfa1)
	)

	mf := newSyntheticDyldInfoOnlyFile(rebaseRaw, addr, 0x100000fa0)

	if got := mf.convertToVMAddr(unknown); got != unknown {
		t.Fatalf("convertToVMAddr(%#x) = %#x, want %#x", unknown, got, unknown)
	}
}

func TestGetSlidPointerAtAddressDyldInfoOnlyUnresolvedSelfBind(t *testing.T) {
	const (
		addr = uint64(0x100000010)
		raw  = uint64(0xfeedface)
	)

	mf := newSyntheticDyldInfoOnlyFile(raw, addr, raw)
	mf.dyldInfoRebaseTargets = map[uint64]uint64{}
	mf.dyldInfoRebaseValues = map[uint64]struct{}{}
	mf.dyldInfoBindsByAddr = map[uint64]types.Bind{
		addr: {
			Name:  "_missing_local_symbol",
			Dylib: mf.LibraryOrdinalName(types.BIND_SPECIAL_DYLIB_SELF),
		},
	}

	got, err := mf.GetSlidPointerAtAddress(addr)
	if err != nil {
		t.Fatalf("GetSlidPointerAtAddress(%#x) error = %v", addr, err)
	}
	if got != 0 {
		t.Fatalf("GetSlidPointerAtAddress(%#x) = %#x, want %#x", addr, got, uint64(0))
	}
}

func TestOpen(t *testing.T) {
	for i := range fileTests {
		tt := &fileTests[i]

		// Use obscured files to prevent Apple’s notarization service from
		// mistaking them as candidates for notarization and rejecting the entire
		// toolchain.
		// See golang.org/issue/34986
		f, err := openObscured(tt.file)
		if err != nil {
			t.Error(err)
			continue
		}
		if !reflect.DeepEqual(f.FileHeader, tt.hdr) {
			t.Errorf("open %s:\n\thave %#v\n\twant %#v\n", tt.file, f.FileHeader, tt.hdr)
			continue
		}
		for i, l := range f.Loads {
			if len(l.Raw()) < 8 {
				t.Errorf("open %s, command %d:\n\tload command %T don't have enough data\n", tt.file, i, l)
			}
		}
		if tt.loads != nil {
			for i, l := range f.Loads {
				if i >= len(tt.loads) {
					break
				}

				want := tt.loads[i]
				if want == nil {
					continue
				}

				switch l := l.(type) {
				case *Segment:
					have := &l.SegmentHeader
					if !reflect.DeepEqual(have, want) {
						t.Errorf("open %s, command %d:\n\thave %#v\n\twant %#v\n", tt.file, i, have, want)
					}
				case *LoadDylib:
					have := l
					have.LoadBytes = nil
					if !reflect.DeepEqual(have, want) {
						t.Errorf("open %s, command %d:\n\thave %#v\n\twant %#v\n", tt.file, i, have, want)
					}
				case *Rpath:
					have := l
					have.LoadBytes = nil
					if !reflect.DeepEqual(have, want) {
						t.Errorf("open %s, command %d:\n\thave %#v\n\twant %#v\n", tt.file, i, have, want)
					}
				default:
					t.Errorf("open %s, command %d: unknown load command\n\thave %#v\n\twant %#v\n", tt.file, i, l, want)
				}
			}
			tn := len(tt.loads)
			fn := len(f.Loads)
			if tn != fn {
				t.Errorf("open %s: len(Loads) = %d, want %d", tt.file, fn, tn)
			}
		}

		if tt.sections != nil {
			for i, sh := range f.Sections {
				if i >= len(tt.sections) {
					break
				}
				have := &sh.SectionHeader
				want := tt.sections[i]
				if !reflect.DeepEqual(have, want) {
					t.Errorf("open %s, section %d:\n\thave %#v\n\twant %#v\n", tt.file, i, have, want)
				}
			}
			tn := len(tt.sections)
			fn := len(f.Sections)
			if tn != fn {
				t.Errorf("open %s: len(Sections) = %d, want %d", tt.file, fn, tn)
			}
		}

		if tt.relocations != nil {
			for i, sh := range f.Sections {
				have := sh.Relocs
				want := tt.relocations[sh.Name]
				if !reflect.DeepEqual(have, want) {
					t.Errorf("open %s, relocations in section %d (%s):\n\thave %#v\n\twant %#v\n", tt.file, i, sh.Name, have, want)
				}
			}
		}
	}
}

func TestOpenFailure(t *testing.T) {
	filename := "file.go"    // not a Mach-O file
	_, err := Open(filename) // don't crash
	if err == nil {
		t.Errorf("open %s: succeeded unexpectedly", filename)
	}
}

func TestOpenFat(t *testing.T) {
	ff, err := openFatObscured("internal/testdata/fat-gcc-386-amd64-darwin-exec.base64")
	if err != nil {
		t.Fatal(err)
	}

	if ff.Magic != types.MagicFat {
		t.Errorf("OpenFat: got magic number %#x, want %#x", ff.Magic, types.MagicFat)
	}
	if len(ff.Arches) != 2 {
		t.Errorf("OpenFat: got %d architectures, want 2", len(ff.Arches))
	}

	for i := range ff.Arches {
		arch := &ff.Arches[i]
		ftArch := &fileTests[i]

		if arch.CPU != ftArch.hdr.CPU || arch.SubCPU != ftArch.hdr.SubCPU {
			t.Errorf("OpenFat: architecture #%d got cpu=%#x subtype=%#x, expected cpu=%#x, subtype=%#x", i, arch.CPU, arch.SubCPU, ftArch.hdr.CPU, ftArch.hdr.SubCPU)
		}

		if !reflect.DeepEqual(arch.FileHeader, ftArch.hdr) {
			t.Errorf("OpenFat header:\n\tgot %#v\n\twant %#v\n", arch.FileHeader, ftArch.hdr)
		}
	}
}

func TestOpenFat64(t *testing.T) {
	data, want := readFatTestdata(t)
	for i, a := range want.Arches {
		if a.Offset == 0 || a.Offset64 != uint64(a.Offset) || a.Size == 0 || a.Size64 != uint64(a.Size) {
			t.Errorf("fat architecture #%d: got Offset64 %#x Size64 %#x, want %#x %#x", i, a.Offset64, a.Size64, a.Offset, a.Size)
		}
	}
	var arches []fatArch64Header
	for _, a := range want.Arches {
		arches = append(arches, arch64(a, uint64(a.Offset), uint64(a.Size)))
	}
	header := fat64Header(t, arches...)
	if len(header) > int(want.Arches[0].Offset) {
		t.Fatalf("test setup: fat64 header (%d bytes) overlaps the first image", len(header))
	}
	copy(data, header)

	ff, err := NewFatFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if ff.Magic != types.MagicFat64 {
		t.Errorf("NewFatFile: got magic number %#x, want %#x", ff.Magic, types.MagicFat64)
	}
	if len(ff.Arches) != len(want.Arches) {
		t.Fatalf("NewFatFile: got %d architectures, want %d", len(ff.Arches), len(want.Arches))
	}
	for i := range ff.Arches {
		got, want := &ff.Arches[i], &want.Arches[i]
		if got.FatArchHeader != want.FatArchHeader {
			t.Errorf("architecture #%d: got header %+v, want %+v", i, got.FatArchHeader, want.FatArchHeader)
		}
		if got.Offset64 != uint64(want.Offset) || got.Size64 != uint64(want.Size) {
			t.Errorf("architecture #%d: got offset %#x size %#x, want %#x %#x", i, got.Offset64, got.Size64, want.Offset, want.Size)
		}
		if !reflect.DeepEqual(got.FileHeader, want.FileHeader) {
			t.Errorf("architecture #%d header:\n\tgot %#v\n\twant %#v\n", i, got.FileHeader, want.FileHeader)
		}
	}
}

// sparseFat64 serves a fat64 header at offset 0 and one image at base, padded
// with zeros to size, so tests can use offsets and sizes beyond 4 GiB without
// a file that large.
type sparseFat64 struct {
	header, image []byte
	base, size    int64
}

func (s sparseFat64) ReadAt(p []byte, off int64) (int, error) {
	src, end := s.header, int64(len(s.header))
	if off >= s.base {
		src, end, off = s.image, s.size, off-s.base
	}
	if off >= end {
		return 0, io.EOF
	}
	var err error
	if int64(len(p)) > end-off {
		p, err = p[:end-off], io.EOF
	}
	clear(p)
	if off < int64(len(src)) {
		copy(p, src[off:])
	}
	return len(p), err
}

// readFatTestdata returns the bytes of the fat test binary and the FatFile
// parsed from a copy of them, so tests are free to modify the bytes.
func readFatTestdata(t *testing.T) ([]byte, *FatFile) {
	t.Helper()
	data, err := obscuretestdata.ReadFile("internal/testdata/fat-gcc-386-amd64-darwin-exec.base64")
	if err != nil {
		t.Fatal(err)
	}
	ff, err := NewFatFile(bytes.NewReader(bytes.Clone(data)))
	if err != nil {
		t.Fatal(err)
	}
	return data, ff
}

// arch64 returns a fat_arch_64 for a's architecture at the given offset and size.
func arch64(a FatArch, offset, size uint64) fatArch64Header {
	return fatArch64Header{CPU: a.CPU, SubCPU: a.SubCPU, Offset: offset, Size: size, Align: a.Align}
}

func fat64Header(t *testing.T, arches ...fatArch64Header) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, v := range []any{types.MagicFat64, uint32(len(arches)), arches} {
		if err := binary.Write(&b, binary.BigEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

func TestOpenFat64Large(t *testing.T) {
	data, src := readFatTestdata(t)
	a := src.Arches[1]
	image := data[a.Offset : a.Offset+a.Size]

	tests := []struct {
		name                 string
		offset, size         uint64
		wantOffset, wantSize uint32
	}{
		{"offset beyond 4 GiB", 1<<32 + 0x4000, uint64(len(image)), 0, uint32(len(image))},
		{"size beyond 4 GiB", 0x4000, 1 << 40, 0x4000, 0},
		{"both beyond 4 GiB", 1<<32 + 0x4000, 1 << 40, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := fat64Header(t, arch64(a, tt.offset, tt.size))
			r := sparseFat64{header, image, int64(tt.offset), int64(tt.size)}
			// Callers that read only the 32-bit Offset and Size must not
			// be handed an image those fields cannot describe.
			_, err := NewFatFile(r)
			var fe *FormatError
			if !errors.As(err, &fe) || fe.off != 8 || !strings.Contains(fe.msg, "does not fit in 32 bits") {
				t.Fatalf("NewFatFile without LargeImages: got error %v, want a FormatError at 8 for an image that does not fit in 32 bits", err)
			}
			ff, err := NewFatFileWithConfig(r, FatConfig{LargeImages: true})
			if err != nil {
				t.Fatal(err)
			}
			got := &ff.Arches[0]
			if got.Offset64 != tt.offset || got.Size64 != tt.size {
				t.Errorf("got Offset64 %#x Size64 %#x, want %#x %#x", got.Offset64, got.Size64, tt.offset, tt.size)
			}
			if got.Offset != tt.wantOffset || got.Size != tt.wantSize {
				t.Errorf("got Offset %#x Size %#x, want %#x %#x", got.Offset, got.Size, tt.wantOffset, tt.wantSize)
			}
			if !reflect.DeepEqual(got.FileHeader, a.FileHeader) {
				t.Errorf("header:\n\tgot %#v\n\twant %#v\n", got.FileHeader, a.FileHeader)
			}
		})
	}
}

func TestOpenFatImagePastEOF(t *testing.T) {
	data, src := readFatTestdata(t)
	a := src.Arches[len(src.Arches)-1]
	end := a.Offset + a.Size
	image := data[a.Offset:end]
	header := fat64Header(t, arch64(a, 1<<32, uint64(len(image))+1))

	for name, r := range map[string]io.ReaderAt{
		"fat":   bytes.NewReader(data[:end-1]),
		"fat64": sparseFat64{header, image, 1 << 32, int64(len(image))},
	} {
		_, err := NewFatFileWithConfig(r, FatConfig{LargeImages: true})
		var fe *FormatError
		if !errors.As(err, &fe) || !strings.Contains(fe.msg, "past end of file") {
			t.Errorf("%s: got error %v, want a FormatError for an image past end of file", name, err)
		}
	}
}

func TestOpenFat64OutOfRange(t *testing.T) {
	tests := []struct {
		name         string
		offset, size uint64
	}{
		{"offset above MaxInt64", 1 << 63, 0x1000},
		{"offset MaxUint64", 1<<64 - 1, 0},
		{"end above MaxInt64", 0x1000, 1<<63 - 1},
		{"size above MaxInt64", 0, 1 << 63},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := fat64Header(t, fatArch64Header{CPU: types.CPUAmd64, Offset: tt.offset, Size: tt.size})
			for _, cfg := range []FatConfig{{}, {LargeImages: true}} {
				_, err := NewFatFileWithConfig(bytes.NewReader(header), cfg)
				var fe *FormatError
				if !errors.As(err, &fe) {
					t.Fatalf("NewFatFileWithConfig(%+v): got error %v, want *FormatError", cfg, err)
				}
				if fe.off != 8 || fe.msg != "fat_arch_64 image out of range" {
					t.Errorf("NewFatFileWithConfig(%+v): got %q at offset %d, want %q at 8 (the fat_arch_64 entry)", cfg, fe.msg, fe.off, "fat_arch_64 image out of range")
				}
			}
		})
	}
}

func TestOpenFat64LargeFile(t *testing.T) {
	data, src := readFatTestdata(t)
	a := src.Arches[0]
	header := fat64Header(t, arch64(a, 1<<32, uint64(a.Size)))
	name := filepath.Join(t.TempDir(), "fat64")
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	// Writing the image at 4 GiB leaves a hole before it, so the file is sparse.
	_, err = f.Write(header)
	if err == nil {
		_, err = f.WriteAt(data[a.Offset:a.Offset+a.Size], 1<<32)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Skipf("cannot create a sparse 4 GiB file: %v", err)
	}

	if ff, err := OpenFat(name); err == nil {
		ff.Close()
		t.Error("OpenFat without LargeImages: succeeded on an image at 4 GiB")
	}
	ff, err := OpenFatWithConfig(name, FatConfig{LargeImages: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ff.Close()
	if got := ff.Arches[0]; got.Offset64 != 1<<32 || got.Offset != 0 || got.Size64 != uint64(a.Size) {
		t.Errorf("got Offset64 %#x Offset %#x Size64 %#x, want %#x 0 %#x", got.Offset64, got.Offset, got.Size64, uint64(1<<32), a.Size)
	}
}

func TestCreateFatTooLarge(t *testing.T) {
	// The inputs are sparse and not Mach-O files: were CreateFat to read
	// one, it would allocate gigabytes and then fail to parse it rather than
	// report that it does not fit.
	tests := []struct {
		name  string
		sizes []int64
		want  int // index of the input that does not fit
	}{
		{"size", []int64{1 << 32}, 0},
		{"offset", []int64{1<<32 - align, 1}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			var in []string
			for i, size := range tt.sizes {
				name := filepath.Join(dir, fmt.Sprintf("in%d", i))
				f, err := os.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				err = f.Truncate(size)
				if cerr := f.Close(); err == nil {
					err = cerr
				}
				if err != nil {
					t.Skipf("cannot create a sparse %d-byte file: %v", size, err)
				}
				in = append(in, name)
			}
			out := filepath.Join(dir, "fat")
			_, err := CreateFat(out, in...)
			want := fmt.Sprintf("failed to add %s: image does not fit in a 32-bit fat file", in[tt.want])
			if err == nil || err.Error() != want {
				t.Errorf("CreateFat: got error %v, want %q", err, want)
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("CreateFat left an output file behind: %v", err)
			}
		})
	}
}

func TestOpenFatTruncatedArch(t *testing.T) {
	for _, magic := range []types.Magic{types.MagicFat, types.MagicFat64} {
		var b bytes.Buffer
		binary.Write(&b, binary.BigEndian, magic)
		binary.Write(&b, binary.BigEndian, uint32(2))
		b.Write(make([]byte, 10))
		_, err := NewFatFile(bytes.NewReader(b.Bytes()))
		var fe *FormatError
		if !errors.As(err, &fe) {
			t.Fatalf("magic %#x: got error %v, want *FormatError", magic, err)
		}
		if fe.off != 8 || !strings.Contains(fe.msg, "invalid fat_arch") {
			t.Errorf("magic %#x: got %q at offset %d, want an invalid fat_arch header at 8", magic, fe.msg, fe.off)
		}
	}
}

// The signatures of NewFatFile and OpenFat are part of the API: callers assign
// them to function values.
var (
	_ func(io.ReaderAt) (*FatFile, error) = NewFatFile
	_ func(string) (*FatFile, error)      = OpenFat
)

func TestFatArchHeaderSizes(t *testing.T) {
	if got := binary.Size(FatArchHeader{}); got != fatArchHeaderSize {
		t.Errorf("binary.Size(FatArchHeader{}) = %d, want %d", got, fatArchHeaderSize)
	}
	if got := binary.Size(fatArch64Header{}); got != fatArch64HeaderSize {
		t.Errorf("binary.Size(fatArch64Header{}) = %d, want %d", got, fatArch64HeaderSize)
	}
}

func TestOpenFatFailure(t *testing.T) {
	filename := "file.go" // not a Mach-O file
	if _, err := OpenFat(filename); err == nil {
		t.Errorf("OpenFat %s: succeeded unexpectedly", filename)
	}

	filename = "internal/testdata/gcc-386-darwin-exec.base64" // not a fat Mach-O
	ff, err := openFatObscured(filename)
	if err != ErrNotFat {
		t.Errorf("OpenFat %s: got %v, want ErrNotFat", filename, err)
	}
	if ff != nil {
		t.Errorf("OpenFat %s: got %v, want nil", filename, ff)
	}
}

func TestRelocTypeString(t *testing.T) {
	if types.X86_64_RELOC_BRANCH.String() != "X86_64_RELOC_BRANCH" {
		t.Errorf("got %v, want %v", types.X86_64_RELOC_BRANCH.String(), "X86_64_RELOC_BRANCH")
	}
	if types.X86_64_RELOC_BRANCH.GoString() != "macho.X86_64_RELOC_BRANCH" {
		t.Errorf("got %v, want %v", types.X86_64_RELOC_BRANCH.GoString(), "macho.X86_64_RELOC_BRANCH")
	}
}

func TestTypeString(t *testing.T) {
	if types.MH_EXECUTE.String() != "EXECUTE" {
		t.Errorf("got %v, want %v", types.MH_EXECUTE.String(), "EXECUTE")
	}
}

func TestOpenBadDysymCmd(t *testing.T) {
	_, err := openObscured("internal/testdata/gcc-amd64-darwin-exec-with-bad-dysym.base64")
	if err == nil {
		t.Fatal("openObscured did not fail when opening a file with an invalid dynamic symbol table command")
	}
}

var fname string

func init() {
	flag.StringVar(&fname, "file", "", "MachO file to test")
}

func TestNewFile(t *testing.T) {
	f, err := os.Open(fname)

	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("file %s not found", fname)
		}
		t.Fatal(err)
	}

	got, err := NewFile(f)
	if err != nil {
		t.Fatalf("NewFile() error = %v", err)
		return
	}

	fmt.Println(got.FileTOC.String())

	if cs := got.CodeSignature(); cs != nil {
		for _, req := range cs.Requirements {
			fmt.Println(req.Detail)
		}

		if len(cs.LaunchConstraintsSelf) > 0 {
			os.WriteFile("lc_self.bin", cs.LaunchConstraintsSelf, 0644)
			lc, err := cstypes.ParseLaunchContraints(cs.LaunchConstraintsSelf)
			if err != nil {
				t.Fatalf("ParseLaunchContraints() error = %v", err)
			}
			dat, err := json.MarshalIndent(lc, "", "  ")
			if err != nil {
				t.Fatalf("json.MarshalIndent() error = %v", err)
			}
			fmt.Println(string(dat))
		}
		if len(cs.LaunchConstraintsParent) > 0 {
			os.WriteFile("lc_parent.bin", cs.LaunchConstraintsParent, 0644)
			lc, err := cstypes.ParseLaunchContraints(cs.LaunchConstraintsParent)
			if err != nil {
				t.Fatalf("ParseLaunchContraints() error = %v", err)
			}
			dat, err := json.MarshalIndent(lc, "", "  ")
			if err != nil {
				t.Fatalf("json.MarshalIndent() error = %v", err)
			}
			fmt.Println(string(dat))
		}
		if len(cs.LaunchConstraintsResponsible) > 0 {
			os.WriteFile("lc_responsible.bin", cs.LaunchConstraintsResponsible, 0644)
			lc, err := cstypes.ParseLaunchContraints(cs.LaunchConstraintsResponsible)
			if err != nil {
				t.Fatalf("ParseLaunchContraints() error = %v", err)
			}
			dat, err := json.MarshalIndent(lc, "", "  ")
			if err != nil {
				t.Fatalf("json.MarshalIndent() error = %v", err)
			}
			fmt.Println(string(dat))
		}
		if len(cs.LibraryConstraints) > 0 {
			os.WriteFile("lib_constraints.bin", cs.LibraryConstraints, 0644)
			lc, err := cstypes.ParseLaunchContraints(cs.LibraryConstraints)
			if err != nil {
				t.Fatalf("ParseLaunchContraints() error = %v", err)
			}
			dat, err := json.MarshalIndent(lc, "", "  ")
			if err != nil {
				t.Fatalf("json.MarshalIndent() error = %v", err)
			}
			fmt.Println(string(dat))
		}
	}

	d, err := got.DWARF()
	if err != nil {
		t.Fatalf("DWARF() error = %v", err)
	}

	r := d.Reader()

	debugStrSec := got.Section("__DWARF", "__debug_str")
	if debugStrSec == nil {
		t.Fatalf("Section() error = section __DWARF.__debug_str not found")
	}

	names, err := d.DumpNames()
	if err != nil {
		t.Errorf("DWARF.DumpNames() error = %v", err)
	}
	for _, name := range names {
		nameStr, err := got.GetCString(debugStrSec.Addr + uint64(name.StrOffset))
		if err != nil {
			t.Errorf("GetCString() error = %v", err)
		}

		for _, hdata := range name.HashData {
			r.Seek(*hdata[0].(*dwarf.Offset))
			entry, err := r.Next()
			if err != nil {
				t.Fatalf("DWARF.Reader().Next() error = %v", err)
			}

			switch entry.Tag {
			case dwarf.TagInlinedSubroutine:
			case dwarf.TagSubroutineType, dwarf.TagSubprogram:
				ty, _ := d.Type(entry.Offset)
				if ty.(*dwarf.FuncType).FileIndex > 0 {
					fs, err := d.FilesForEntry(entry)
					if err != nil {
						t.Fatalf("DWARF.FilesForEntry() error = %v", err)
					}
					fmt.Printf("TAG: %s, NAME: %s, TYPE: %s\nFILE: %s\n", entry.Tag, nameStr, ty, fs[ty.(*dwarf.FuncType).FileIndex].Name)
				}
			default:
				ty, _ := d.Type(entry.Offset)
				declFile, dOK := entry.Val(dwarf.AttrDeclFile).(int64)
				callFile, cOK := entry.Val(dwarf.AttrCallFile).(int64)
				if dOK || cOK {
					fs, err := d.FilesForEntry(entry)
					if err != nil {
						t.Fatalf("DWARF.FilesForEntry() error = %v", err)
					}
					fmt.Printf("TAG: %s, NAME: %s, TYPE: %s\nFILE: %s\n", entry.Tag, nameStr, ty, fs[declFile+callFile].Name)
				} else {
					fmt.Printf("TAG: %s, NAME: %s, TYPE: %s\n", entry.Tag, nameStr, ty)
				}
			}
		}
	}

	nameSpaces, err := d.DumpNamespaces()
	if err != nil {
		t.Fatalf("DWARF.DumpNamespaces() error = %v", err)
	}
	for _, ns := range nameSpaces {
		nsStr, err := got.GetCString(debugStrSec.Addr + uint64(ns.StrOffset))
		if err != nil {
			t.Errorf("GetCString() error = %v", err)
		}
		for _, hdata := range ns.HashData {
			r.Seek(*hdata[0].(*dwarf.Offset))
			entry, err := r.Next()
			if err != nil {
				t.Fatalf("DWARF.Reader().Next() error = %v", err)
			}

			typ, err := d.Type(entry.Offset)
			if err != nil {
				t.Fatalf("DWARF.Type() error = %v", err)
			}
			fmt.Printf("TAG: %s, NAME: %s, TYPE: %s\n", entry.Tag, nsStr, typ)
		}
	}

	objc, err := d.DumpObjC()
	if err != nil {
		t.Fatalf("DWARF.DumpObjC() error = %v", err)
	}
	for _, oc := range objc {
		nsStr, err := got.GetCString(debugStrSec.Addr + uint64(oc.StrOffset))
		if err != nil {
			t.Errorf("GetCString() error = %v", err)
		}
		fmt.Println(nsStr)
	}

	types, err := d.DumpTypes()
	if err != nil {
		t.Fatalf("DWARF.LookDumpTypesupType() error = %v", err)
	}
	for _, typ := range types {
		typStr, err := got.GetCString(debugStrSec.Addr + uint64(typ.StrOffset))
		if err != nil {
			t.Errorf("GetCString() error = %v", err)
		}
		fmt.Println(typStr)
	}

	off, err := d.LookupType("thread")
	if err != nil {
		t.Fatalf("DWARF.LookupType() error = %v", err)
	}

	r.Seek(off)

	entry, err := r.Next()
	if err != nil {
		t.Fatalf("DWARF.Reader().Next() error = %v", err)
	}

	if entry.Tag == dwarf.TagStructType {
		typ, err := d.Type(entry.Offset)
		if err != nil {
			t.Errorf("DWARF entry.Type() error = %v", err)
		}
		if t1, ok := typ.(*dwarf.StructType); ok {
			if strings.EqualFold(t1.StructName, "thread") {
				if !t1.Incomplete {
					fmt.Println(t1.Defn(false))
				}
			}
		}
	}
}

func TestNewFileWithSwift(t *testing.T) {
	f, err := os.Open(fname)

	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("file %s not found", fname)
		}
		t.Fatal(err)
	}

	got, err := NewFile(f)
	if err != nil {
		t.Fatalf("NewFile() error = %v", err)
		return
	}

	if entry, err := got.GetSwiftEntry(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftEntry() error = %v", err)
	} else {
		fmt.Println("GetSwiftEntry" + strings.Repeat("-", 80))
		fmt.Printf("%#x: entry\n", entry)
	}

	if bins, err := got.GetSwiftBuiltinTypes(); err != nil {
		if !errors.Is(err, ErrSwiftSectionError) {
			t.Fatalf("GetSwiftBuiltinTypes() error = %v", err)
		}
	} else {
		fmt.Println("GetSwiftBuiltinTypes" + strings.Repeat("-", 80))
		for _, bin := range bins {
			fmt.Println(bin.Verbose())
		}
	}

	if refStrs, err := got.GetSwiftReflectionStrings(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftReflectionStrings() error = %v", err)
	} else {
		fmt.Println("GetSwiftReflectionStrings" + strings.Repeat("-", 80))
		for addr, refstr := range refStrs {
			fmt.Printf("%#x: %s\n", addr, refstr)
		}
	}

	if fds, err := got.GetSwiftFields(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftFields() error = %v", err)
	} else {
		fmt.Println("GetSwiftFields" + strings.Repeat("-", 80))
		for _, f := range fds {
			fmt.Println(f.Verbose())
		}
	}

	if atyps, err := got.GetSwiftAssociatedTypes(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftAssociatedTypes() error = %v", err)
	} else {
		fmt.Println("GetSwiftAssociatedTypes" + strings.Repeat("-", 80))
		for _, at := range atyps {
			fmt.Println(at.Verbose())
		}
	}

	if typs, err := got.GetSwiftColocateTypeDescriptors(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetColocateTypeDescriptors() error = %v", err)
	} else {
		fmt.Println("GetColocateTypeDescriptors" + strings.Repeat("-", 80))
		for _, typ := range typs {
			fmt.Println(typ.Verbose())
		}
	}

	if mdatas, err := got.GetSwiftColocateMetadata(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetColocateMetadata() error = %v", err)
	} else {
		fmt.Println("GetColocateMetadata" + strings.Repeat("-", 80))
		for _, mdat := range mdatas {
			fmt.Println(mdat.Verbose())
		}
	}

	if refStrs, err := got.GetSwiftTypeRefs(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftTypeRefs() error = %v", err)
	} else {
		fmt.Println("GetSwiftTypeRefs" + strings.Repeat("-", 80))
		for addr, refstr := range refStrs {
			fmt.Printf("%#x: %s\n", addr, refstr)
		}
	}

	if typs, err := got.GetSwiftTypes(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftTypes() error = %v", err)
	} else {
		fmt.Println("GetSwiftTypes" + strings.Repeat("-", 80))
		for _, t := range typs {
			fmt.Println(t)
		}
	}

	if prots, err := got.GetSwiftProtocols(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftProtocols() error = %v", err)
	} else {
		fmt.Println("GetSwiftProtocols" + strings.Repeat("-", 80))
		for _, prot := range prots {
			fmt.Println(prot.Verbose())
		}
	}

	if protsconfs, err := got.GetSwiftProtocolConformances(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftProtocolConformances() error = %v", err)
	} else {
		fmt.Println("GetSwiftProtocolConformances" + strings.Repeat("-", 80))
		for _, prot := range protsconfs {
			fmt.Println(prot.Verbose())
		}
	}

	if mpenums, err := got.GetSwiftMultiPayloadEnums(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetMultiPayloadEnums() error = %v", err)
	} else {
		fmt.Println("GetMultiPayloadEnums" + strings.Repeat("-", 80))
		for _, e := range mpenums {
			fmt.Println(e)
		}
	}

	if clos, err := got.GetSwiftClosures(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftClosures() error = %v", err)
	} else {
		fmt.Println("GetSwiftClosures" + strings.Repeat("-", 80))
		for _, c := range clos {
			fmt.Println(c)
		}
	}

	if rep, err := got.GetSwiftDynamicReplacementInfo(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftDynamicReplacementInfo() error = %v", err)
	} else {
		fmt.Println("GetSwiftDynamicReplacementInfo" + strings.Repeat("-", 80))
		if rep != nil {
			fmt.Println(rep)
		}
	}

	if rep, err := got.GetSwiftDynamicReplacementInfoForOpaqueTypes(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftDynamicReplacementInfoForOpaqueTypes() error = %v", err)
	} else {
		fmt.Println("GetSwiftDynamicReplacementInfoForOpaqueTypes" + strings.Repeat("-", 80))
		if rep != nil {
			fmt.Println(rep)
		}
	}

	if afuncs, err := got.GetSwiftAccessibleFunctions(); err != nil && !errors.Is(err, ErrSwiftSectionError) {
		t.Fatalf("GetSwiftAccessibleFunctions() error = %v", err)
	} else {
		fmt.Println("GetSwiftAccessibleFunctions" + strings.Repeat("-", 80))
		if afuncs != nil {
			fmt.Println(afuncs)
		}
	}
}

func TestNewFileWithObjC(t *testing.T) {
	f, err := os.Open(fname)

	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("file %s not found", fname)
		}
		t.Fatal(err)
	}

	got, err := NewFile(f)
	if err != nil {
		t.Fatalf("NewFile() error = %v", err)
		return
	}

	if got.HasObjC() {
		fmt.Println("HasPlusLoadMethod: ", got.HasPlusLoadMethod())
		fmt.Println(got.GetObjCToc())

		info, err := got.GetObjCImageInfo()
		if err != nil && !errors.Is(err, ErrObjcSectionNotFound) {
			t.Fatalf("GetObjCImageInfo() error = %v", err)
		}
		fmt.Printf("ObjCImageInfo:\n%s\n\n", info.Flags)

		if cfstrs, err := got.GetCFStrings(); err == nil {
			fmt.Println("CFStrings")
			fmt.Println("---------")
			for _, cfstr := range cfstrs {
				fmt.Printf("%#x: %#v\n", cfstr.Address, cfstr.Name)
			}
		} else {
			if !errors.Is(err, ErrObjcSectionNotFound) {
				t.Fatalf(err.Error())
			}
		}

		if meths, err := got.GetObjCMethodLists(); err == nil {
			fmt.Println("_OBJC_INSTANCE_METHODS")
			fmt.Println("----------------------")
			for _, m := range meths {
				fmt.Printf("%#x: (%s) %s [%d]\n", m.ImpVMAddr, m.ReturnType(), m.Name, m.NumberOfArguments())
			}
		} else {
			if !errors.Is(err, ErrObjcSectionNotFound) {
				t.Fatalf(err.Error())
			}
		}

		if protos, err := got.GetObjCProtocols(); err == nil {
			for _, proto := range protos {
				fmt.Println(proto.String())
			}
		} else {
			if !errors.Is(err, ErrObjcSectionNotFound) {
				t.Fatalf(err.Error())
			}
		}

		if classes, err := got.GetObjCClasses(); err == nil {
			for _, class := range classes {
				fmt.Println(class.Verbose())
			}
		} else {
			if !errors.Is(err, ErrObjcSectionNotFound) {
				t.Fatalf(err.Error())
			}
		}

		if nlclasses, err := got.GetObjCNonLazyClasses(); err == nil {
			for _, class := range nlclasses {
				fmt.Println(class.String())
			}
		} else {
			t.Fatalf(err.Error())
		}

		if cats, err := got.GetObjCCategories(); err == nil {
			for _, cat := range cats {
				fmt.Println(cat.String())
			}
		} else {
			t.Fatalf(err.Error())
		}

		if nlcats, err := got.GetObjCNonLazyCategories(); err == nil {
			for _, cat := range nlcats {
				fmt.Println(cat.String())
			}
		} else {
			t.Fatalf(err.Error())
		}

		if selRefs, err := got.GetObjCProtoReferences(); err == nil {
			fmt.Println("@proto refs")
			for off, prot := range selRefs {
				fmt.Printf("%#x -> %#x: %s\n", off, prot.Ptr, prot.Name)
			}
		} else {
			t.Fatalf(err.Error())
		}
		if selRefs, err := got.GetObjCClassReferences(); err == nil {
			fmt.Println("@class refs")
			for off, sel := range selRefs {
				fmt.Printf("%#x -> %#x: %s\n", off, sel.ClassPtr, sel.Name)
			}
		} else {
			t.Fatalf(err.Error())
		}
		if selRefs, err := got.GetObjCSuperReferences(); err == nil {
			fmt.Println("@super refs")
			for off, sel := range selRefs {
				fmt.Printf("%#x -> %#x: %s\n", off, sel.ClassPtr, sel.SuperClass)
			}
		} else {
			t.Fatalf(err.Error())
		}
		if selRefs, err := got.GetObjCSelectorReferences(); err == nil {
			fmt.Println("@selectors refs")
			for off, sel := range selRefs {
				fmt.Printf("%#x -> %#x: %s\n", off, sel.VMAddr, sel.Name)
			}
		} else {
			t.Fatalf(err.Error())
		}
		if methods, err := got.GetObjCMethodNames(); err == nil {
			fmt.Printf("\n@methods\n")
			for vmaddr, method := range methods {
				fmt.Printf("%#x: %s\n", vmaddr, method)
			}
		} else {
			t.Fatalf(err.Error())
		}
	}
}

// cstringReader maps virtual addresses directly to in-memory offsets.
type cstringReader struct {
	*bytes.Reader
	chunk   int
	readErr error
	stall   bool
}

func (r *cstringReader) SeekToAddr(addr uint64) error {
	_, err := r.Seek(int64(addr), io.SeekStart)
	return err
}

func (r *cstringReader) ReadAt(p []byte, off int64) (int, error) {
	if r.stall || r.readErr != nil {
		return 0, r.readErr
	}
	if r.chunk > 0 && len(p) > r.chunk {
		p = p[:r.chunk]
	}
	return r.Reader.ReadAt(p, off)
}

func (r *cstringReader) ReadAtAddr(p []byte, addr uint64) (int, error) {
	return r.ReadAt(p, int64(addr))
}

func TestCStringReaders(t *testing.T) {
	readFailure := errors.New("read failure")
	for _, tc := range []struct {
		name    string
		data    string
		want    string
		err     error
		chunk   int
		stall   bool
		readErr error
	}{
		{name: "empty", data: "\x00"},
		{name: "short", data: "hello\x00ignored", want: "hello"},
		{
			name: "last byte of chunk", data: strings.Repeat("x", 4095) + "\x00",
			want: strings.Repeat("x", 4095),
		},
		{
			name: "chunk boundary", data: strings.Repeat("x", 4096) + "\x00",
			want: strings.Repeat("x", 4096),
		},
		{
			name: "multiple chunks", data: strings.Repeat("x", 9000) + "\x00",
			want: strings.Repeat("x", 9000),
		},
		{name: "short reads", data: "hello world\x00", want: "hello world", chunk: 3},
		{
			name: "cap terminator", data: strings.Repeat("x", (1<<20)-1) + "\x00",
			want: strings.Repeat("x", (1<<20)-1),
		},
		{name: "past cap", data: strings.Repeat("x", 1<<20) + "\x00", err: ErrCStringNoTerminator},
		{name: "missing", err: ErrCStringNotFound},
		{name: "unterminated", data: "hello", err: ErrCStringNoTerminator},
		{name: "unterminated chunk", data: strings.Repeat("x", 4096), err: ErrCStringNoTerminator},
		{name: "stalled", stall: true, err: ErrCStringNotFound},
		{name: "read error", readErr: readFailure, err: readFailure},
	} {
		for _, offset := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/offset=%t", tc.name, offset), func(t *testing.T) {
				f := &File{customAddressReader: true, cr: &cstringReader{
					Reader: bytes.NewReader([]byte("pad" + tc.data)),
					chunk:  tc.chunk, stall: tc.stall, readErr: tc.readErr,
				}}
				var got string
				var err error
				location := "address"
				if offset {
					location = "offset"
					got, err = f.GetCStringAtOffset(3)
				} else {
					got, err = f.GetCString(3)
				}
				if got != tc.want || !errors.Is(err, tc.err) {
					t.Fatalf("got %q, %v; want string length %d, %v", got, err, len(tc.want), tc.err)
				}
				if tc.err != nil {
					wantErr := fmt.Sprintf("%s at %s 0x3", tc.err, location)
					if tc.readErr != nil {
						wantErr = fmt.Sprintf("failed to read at %s 0x3: %s", location, tc.err)
					}
					if err.Error() != wantErr {
						t.Fatalf("error = %q; want %q", err, wantErr)
					}
				}
				// Reusing a pooled buffer must not change a returned string.
				if tc.err == nil {
					f.cr = &cstringReader{Reader: bytes.NewReader([]byte("overwrite\x00"))}
					_, _ = f.GetCString(0)
					if got != tc.want {
						t.Fatal("returned string changed after buffer reuse")
					}
				}
			})
		}
	}
}

func TestCStringFileBacking(t *testing.T) {
	for _, tc := range []struct {
		name     string
		addr     uint64
		offset   int
		data     string
		want     string
		err      error
		zeroFill types.SectionFlag
		memsz    uint64
		fileEnd  int
	}{
		{name: "last file byte", addr: 0x11fc, offset: 0x3fc, data: "end\x00", want: "end"},
		{name: "BSS alias", addr: 0x1200, offset: 0x400, data: "alias\x00", err: ErrCStringNotFound},
		{
			name: "cross file boundary", addr: 0x11fc, offset: 0x3fc, data: "partalias\x00",
			err: ErrCStringNoTerminator,
		},
		{
			name: "cross memory boundary", addr: 0x100c, offset: 0x20c, data: "partalias\x00",
			memsz: 0x10, err: ErrCStringNoTerminator,
		},
		{
			name: "truncated prefix", addr: 0x1000, offset: 0x200, data: "hello", fileEnd: 0x205,
			err: ErrCStringNoTerminator,
		},
		{name: "past physical end", addr: 0x1080, fileEnd: 0x205, err: ErrCStringNotFound},
		{
			name: "zero fill alias", addr: 0x1040, offset: 0x240, data: "alias\x00",
			zeroFill: types.Zerofill, err: ErrCStringNotFound,
		},
		{
			name: "GB zero fill alias", addr: 0x1040, offset: 0x240, data: "alias\x00",
			zeroFill: types.GbZerofill, err: ErrCStringNotFound,
		},
		{
			name: "thread local zero fill alias", addr: 0x1040, offset: 0x240, data: "alias\x00",
			zeroFill: types.ThreadLocalZerofill, err: ErrCStringNotFound,
		},
		{
			name: "cross zero fill", addr: 0x103c, offset: 0x23c, data: "partalias\x00",
			zeroFill: types.Zerofill, err: ErrCStringNoTerminator,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			segment := types.Segment64{Addr: 0x1000, Memsz: 0x600, Offset: 0x200, Filesz: 0x200}
			if tc.memsz != 0 {
				segment.Memsz = tc.memsz
			}
			var sections []types.Section64
			if tc.zeroFill != 0 {
				sections = append(sections, types.Section64{Addr: 0x1040, Size: 0x20, Flags: tc.zeroFill})
			}
			data := fileBackingMachO(t, segment, sections...)
			copy(data[tc.offset:], tc.data)
			if tc.fileEnd != 0 {
				data = data[:tc.fileEnd]
			}
			f, err := NewFile(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			got, err := f.GetCString(tc.addr)
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("GetCString(%#x) = %q, %v; want %q, %v", tc.addr, got, err, tc.want, tc.err)
			}
		})
	}
}

func TestCStringConfiguredReaders(t *testing.T) {
	const cacheAddr = 0x9000
	data := fileBackingMachO(t, types.Segment64{
		Addr: 0x1000, Memsz: 0x600, Offset: 0x200, Filesz: 0x200,
	})
	copy(data[0x480:], "configured\x00")
	for _, mode := range []string{"cache reader", "section reader", "converter only"} {
		t.Run(mode, func(t *testing.T) {
			converter := &types.VMAddrConverter{VMAddr2Offet: func(addr uint64) (uint64, error) {
				if addr < cacheAddr || addr-cacheAddr >= 0x20 {
					return 0, io.EOF
				}
				return 0x480 + addr - cacheAddr, nil
			}}
			reader := types.NewCustomSectionReader(bytes.NewReader(data), converter, 0, int64(len(data)))
			var config FileConfig
			switch mode {
			case "section reader":
				config = FileConfig{SectionReader: reader}
			case "converter only":
				config = FileConfig{VMAddrConverter: *converter}
			default:
				config = FileConfig{CacheReader: reader}
			}
			f, err := NewFile(bytes.NewReader(data), config)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.getOffset(cacheAddr); err == nil {
				t.Fatal("test setup: configured-reader address maps to the standalone file")
			}
			if got, err := f.GetCString(cacheAddr); got != "configured" || err != nil {
				t.Fatalf("GetCString() = %q, %v", got, err)
			}
			if !f.addrResolvable(cacheAddr) {
				t.Fatal("configured-reader address is unresolvable")
			}
		})
	}
}

func TestCStringPointerConverterKeepsBackingBounds(t *testing.T) {
	data := fileBackingMachO(t, types.Segment64{
		Addr: 0x1000, Memsz: 0x600, Offset: 0x200, Filesz: 0x200,
	})
	copy(data[0x400:], "alias\x00")
	config := FileConfig{VMAddrConverter: types.VMAddrConverter{
		Converter: func(value uint64) uint64 { return value },
	}}
	f, err := NewFile(bytes.NewReader(data), config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.GetCString(0x1200); got != "" || !errors.Is(err, ErrCStringNotFound) {
		t.Fatalf("GetCString() = %q, %v; want no BSS alias", got, err)
	}
}

func TestUTF16String(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, tc := range []struct {
			name  string
			codes []uint16
			want  string
		}{
			{"empty", nil, ""},
			{"text", []uint16{'A', 0, 0xe9, 0x4e2d}, "A\x00é中"},
			{"pair", []uint16{0xd83d, 0xde00}, "😀"},
			{"invalid", []uint16{0xd800, 'A', 0xdc00, 0xd800}, "�A��"},
			{"adjacent pairs", []uint16{0xd800, 0xd83d, 0xde00, 0xdc00}, "�😀�"},
		} {
			t.Run(fmt.Sprintf("%s/%s", order, tc.name), func(t *testing.T) {
				data := make([]byte, len(tc.codes)*2)
				for i, code := range tc.codes {
					order.PutUint16(data[i*2:], code)
				}
				f := &File{cr: &cstringReader{Reader: bytes.NewReader(data)}}
				f.ByteOrder = order
				got, err := f.getUTF16String(0, uint64(len(tc.codes)))
				if err != nil || got != tc.want {
					t.Fatalf("got %q, %v; want %q", got, err, tc.want)
				}
			})
		}
	}
	f := &File{cr: &cstringReader{Reader: bytes.NewReader(nil)}}
	f.ByteOrder = binary.LittleEndian
	if _, err := f.getUTF16String(0, 1); !errors.Is(err, io.EOF) || err.Error() != "failed to read UTF-16 string at address 0x0: EOF" {
		t.Fatalf("read error: %v", err)
	}
	if _, err := f.getUTF16String(0, (1<<20)+1); err == nil || err.Error() != "implausible UTF-16 char count 1048577 at address 0x0" {
		t.Fatalf("cap error: %v", err)
	}
	f.cr = &cstringReader{Reader: bytes.NewReader(make([]byte, 2<<20))}
	if got, err := f.getUTF16String(0, 1<<20); err != nil || got != strings.Repeat("\x00", 1<<20) {
		t.Fatalf("at cap: length=%d err=%v", len(got), err)
	}
}

var benchmarkCString string

// One operation reads every C string in the selected on-disk section.
func BenchmarkGetCString(b *testing.B) {
	var f *File
	var closeFile func() error
	var section *types.Section
	for _, path := range []string{"/usr/bin/awk", "/usr/bin/strings", "/usr/bin/otool", "/usr/lib/dyld"} {
		candidate, err := Open(path)
		var closeCandidate func() error
		if err == nil {
			closeCandidate = candidate.Close
		} else {
			fat, fatErr := OpenFat(path)
			if fatErr != nil {
				continue
			}
			if len(fat.Arches) == 0 {
				_ = fat.Close()
				continue
			}
			candidate = fat.Arches[0].File
			closeCandidate = fat.Close
		}
		if sec := candidate.Section("__TEXT", "__cstring"); sec != nil && sec.Size > 0 {
			f, closeFile, section = candidate, closeCandidate, sec
			b.Logf("fixture: %s (%s), section bytes: %d", path, f.CPU, sec.Size)
			break
		}
		_ = closeCandidate()
	}
	if f == nil {
		b.Skip("no on-disk macOS Mach-O with __TEXT.__cstring available")
	}
	defer closeFile()
	data, err := section.Data()
	if err != nil {
		b.Fatal(err)
	}
	var addresses []uint64
	for off := 0; off < len(data); {
		n := bytes.IndexByte(data[off:], 0)
		if n < 0 {
			b.Fatal("unterminated __cstring section")
		}
		addresses = append(addresses, section.Addr+uint64(off))
		off += n + 1
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, addr := range addresses {
			s, err := f.GetCString(addr)
			if err != nil {
				b.Fatal(err)
			}
			benchmarkCString = s
		}
	}
}

// Both benchmarks use the same real Mach-O and include all returned strings.
func openCStringBenchmark(b *testing.B) *File {
	b.Helper()
	for _, path := range []string{"/usr/bin/plutil", "/usr/bin/defaults", "/usr/bin/security"} {
		f, err := Open(path)
		var closeFile func() error
		if err == nil {
			closeFile = f.Close
		} else {
			fat, err := OpenFat(path)
			if err != nil {
				continue
			}
			if len(fat.Arches) == 0 {
				_ = fat.Close()
				continue
			}
			f, closeFile = fat.Arches[0].File, fat.Close
		}
		if f.Section("__TEXT", "__cstring") != nil && (f.Section("__DATA", "__cfstring") != nil || f.Section("__DATA_CONST", "__cfstring") != nil) {
			b.Cleanup(func() { _ = closeFile() })
			b.Logf("fixture: %s (%s)", path, f.CPU)
			return f
		}
		_ = closeFile()
	}
	b.Skip("no on-disk macOS Mach-O with __TEXT.__cstring and __cfstring")
	return nil
}

func BenchmarkGetCStrings(b *testing.B) {
	f := openCStringBenchmark(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := f.GetCStrings(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGetCFStrings(b *testing.B) {
	f := openCStringBenchmark(b)
	if _, err := f.GetCFStrings(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := f.GetCFStrings(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestFindAddressSymbols(t *testing.T) {
	f := &File{
		FileTOC: FileTOC{Loads: loads{&DyldExportsTrie{LinkEditData{LinkEditDataCmd: types.LinkEditDataCmd{Size: 1}}}}},
		Symtab:  &Symtab{Syms: []Symbol{{Name: "a", Value: 1}, {Name: "b", Value: 2}, {Name: "c", Value: 1}}},
		exp:     []trie.TrieExport{{Name: "export", Address: 1}},
	}
	if _, err := f.FindAddressSymbols(1); err != nil {
		t.Fatal(err)
	}

	// ipsw demangles symbol names in place
	f.Symtab.Syms[0].Name = "demangled"

	got, err := f.FindAddressSymbols(1)
	if err != nil {
		t.Fatal(err)
	}
	want := []Symbol{{Name: "demangled", Value: 1}, {Name: "c", Value: 1}, {Name: "export", Value: 1}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("FindAddressSymbols(1) = %v, want %v", got, want)
	}
}
