package macho

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/swift"
)

// newLoadTestFile parses a 64-bit image that has only one load command, with
// the given fields after its cmd and cmdsize, and then the payload.
func newLoadTestFile(cmd types.LoadCmd, fields any, payload []byte) (*File, error) {
	var command bytes.Buffer
	size := uint32(8 + binary.Size(fields))
	for _, part := range []any{cmd, size, fields} {
		if err := binary.Write(&command, binary.LittleEndian, part); err != nil {
			return nil, err
		}
	}
	header := types.FileHeader{
		Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_EXECUTE,
		NCommands: 1, SizeCommands: size,
	}
	data := make([]byte, types.FileHeaderSize64)
	header.Put(data, binary.LittleEndian)
	data = append(append(data, command.Bytes()...), payload...)
	return NewFile(bytes.NewReader(data))
}

const linkEditPayloadOffset = types.FileHeaderSize64 + 16 // of newLoadTestFile

func TestThreadCountPastCommand(t *testing.T) {
	for _, command := range []types.LoadCmd{types.LC_THREAD, types.LC_UNIXTHREAD} {
		// Four times the last count is 4 in 32 bits, the size of the state that follows.
		for _, count := range []uint32{2, 1<<32 - 1, 1<<30 + 1} {
			_, err := newLoadTestFile(command, []uint32{6, count, 0}, nil)
			requireErrorContains(t, err, fmt.Sprintf("failed to read %s state struct data: "+
				"%d words take %d bytes but the command has 4 left",
				command, count, uint64(count)*4))
		}
	}
}

func TestTwolevelHintCountPastCommand(t *testing.T) {
	f, err := newLoadTestFile(types.LC_TWOLEVEL_HINTS, []uint32{0, 1, 7}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hints := f.Loads[0].(*TwolevelHints).Hints; len(hints) != 1 || hints[0] != 7 {
		t.Fatalf("hints = %v", hints)
	}
	for _, count := range []uint32{2, 1<<30 + 1, 1<<32 - 1} {
		_, err := newLoadTestFile(types.LC_TWOLEVEL_HINTS, []uint32{0, count, 7}, nil)
		requireErrorContains(t, err, fmt.Sprintf(
			"%d hints take %d bytes but the command has 4 left", count, uint64(count)*4))
	}
}

func TestNotePayload(t *testing.T) {
	type note struct {
		Owner        [16]byte
		Offset, Size uint64
	}
	const offset = types.FileHeaderSize64 + 40
	f, err := newLoadTestFile(types.LC_NOTE, note{Offset: offset, Size: 4}, []byte("note"))
	if err != nil {
		t.Fatal(err)
	}
	if data := f.Loads[0].(*Note).Data; string(data) != "note" {
		t.Fatalf("data = %q", data)
	}
	for _, tc := range []struct {
		offset, size uint64
		want         string
	}{
		{offset, 5, "0x5 bytes at offset 0x48"},
		{offset, 1 << 62, "0x4000000000000000 bytes at offset 0x48"},
		{offset, 1<<64 - 1, "0xffffffffffffffff bytes at offset 0x48"},
		{1 << 63, 4, "offset 0x8000000000000000 overflows a file offset"},
		{1<<63 - 1, 4, "0x4 bytes at offset 0x7fffffffffffffff"},
	} {
		_, err := newLoadTestFile(types.LC_NOTE, note{Offset: tc.offset, Size: tc.size},
			[]byte("note"))
		requireErrorContains(t, err, "failed to read Note data at offset=")
		requireErrorContains(t, err, tc.want)
	}
}

// These commands are parsed together with their __LINKEDIT data.
func TestLinkEditSizePastFile(t *testing.T) {
	for _, command := range []types.LoadCmd{
		types.LC_CODE_SIGNATURE, types.LC_SEGMENT_SPLIT_INFO, types.LC_DATA_IN_CODE,
	} {
		for _, size := range []uint32{9, 1<<32 - 1} {
			_, err := newLoadTestFile(
				command, []uint32{linkEditPayloadOffset, size}, make([]byte, 8))
			requireErrorContains(t, err, fmt.Sprintf("%#x bytes at offset 0x30", size))
		}
	}
}

// The data of these commands is read when it is first needed.
func TestLazyLinkEditSizePastFile(t *testing.T) {
	for _, tc := range []struct {
		command types.LoadCmd
		read    func(*File) error
	}{
		{types.LC_DYLD_EXPORTS_TRIE, onlyError((*File).DyldExports)},
		{types.LC_DYLD_CHAINED_FIXUPS, onlyError((*File).DyldChainedFixups)},
		{types.LC_FUNCTION_VARIANTS, onlyError((*File).GetFunctionVariants)},
		{types.LC_FUNCTION_VARIANT_FIXUPS, onlyError((*File).GetFunctionVariantFixups)},
	} {
		for _, size := range []uint32{9, 1<<32 - 1} {
			f, err := newLoadTestFile(
				tc.command, []uint32{linkEditPayloadOffset, size}, make([]byte, 8))
			if err != nil {
				t.Fatal(err)
			}
			requireErrorContains(t, tc.read(f), fmt.Sprintf("%#x bytes at offset 0x30", size))
		}
	}
}

func TestFunctionStartsSizePastFile(t *testing.T) {
	for _, size := range []uint32{9, 1<<32 - 1} {
		f, err := newLoadTestFile(types.LC_FUNCTION_STARTS,
			[]uint32{linkEditPayloadOffset, size}, []byte{4, 4, 0, 0, 0, 0, 0, 0})
		if err != nil {
			t.Fatal(err)
		}
		if funcs := f.GetFunctions(); len(funcs) != 0 {
			t.Errorf("%#x bytes: functions = %+v", size, funcs)
		}
	}
}

func TestSplitInfoChangedPastFile(t *testing.T) {
	f, err := newLoadTestFile(
		types.LC_SEGMENT_SPLIT_INFO, []uint32{linkEditPayloadOffset, 8}, make([]byte, 8))
	if err != nil {
		t.Fatal(err)
	}
	f.Loads[0].(*SplitInfo).Size = 1<<32 - 1
	err = f.ForEachV2SplitSegReference(
		func(_, _, _, _ uint64, _ types.SplitInfoKind) { t.Error("handler was called") })
	requireErrorContains(t, err, "0xffffffff bytes at offset 0x30")
}

func TestDyldInfoSizePastFile(t *testing.T) {
	const offset = types.FileHeaderSize64 + 48
	pair := func(index int) []uint32 {
		fields := make([]uint32, 10)
		fields[2*index], fields[2*index+1] = offset, 1<<32-1
		return fields
	}
	binds := onlyError((*File).GetBindInfo)
	for i, read := range []func(*File) error{
		onlyError((*File).GetRebaseInfo),
		binds, binds, binds,
		onlyError((*File).GetExports),
	} {
		f, err := newLoadTestFile(types.LC_DYLD_INFO_ONLY, pair(i), make([]byte, 8))
		if err != nil {
			t.Fatal(err)
		}
		requireErrorContains(t, read(f), "0xffffffff bytes at offset 0x50")
	}
}

func TestDWARFRefusesDeclaredSizePastStream(t *testing.T) {
	for _, declared := range []uint64{2, 1 << 40, 1<<64 - 1} {
		var data bytes.Buffer
		data.WriteString("ZLIB")
		data.Write(binary.BigEndian.AppendUint64(nil, declared))
		w := zlib.NewWriter(&data)
		if _, err := w.Write([]byte{7}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		size := int64(data.Len())
		section := &types.Section{SectionHeader: types.SectionHeader{
			Seg: "__DWARF", Name: "__zdebug_info", Size: uint64(size),
		}}
		reader := bytes.NewReader(data.Bytes())
		section.SetReaders(reader, io.NewSectionReader(reader, 0, size))
		_, err := (&File{FileTOC: FileTOC{Sections: []*types.Section{section}}}).DWARF()
		requireErrorContains(t, err, fmt.Sprintf("failed to uncompress section "+
			"__DWARF.__zdebug_info to its declared %#x bytes", declared))
	}
}

func TestAddressRangePastFile(t *testing.T) {
	f, err := NewFile(bytes.NewReader(swiftContextFixture(0x2800, 0x1000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	data, err := f.GetFunctionData(types.Function{StartAddr: 0x1a00, EndAddr: 0x1a04})
	if err != nil || string(data) != "Leaf" {
		t.Fatalf("function data = %q, %v", data, err)
	}
	for _, tc := range []struct {
		start, end uint64
		want       string
	}{
		{0x1a00, 1 << 62, "failed to read 0x3fffffffffffe600 bytes of data at address 0x1a00"},
		{0x1a00, 1<<64 - 1, "failed to read 0xffffffffffffe5ff bytes of data at address 0x1a00"},
		{0x1a00, 0x1a00, "invalid function range 0x1a00 - 0x1a00"},
		{0x1a00, 0x1000, "invalid function range 0x1a00 - 0x1000"},
	} {
		_, err := f.GetFunctionData(types.Function{StartAddr: tc.start, EndAddr: tc.end})
		requireErrorContains(t, err, tc.want)
	}
}

func TestCStringSectionSizePastFile(t *testing.T) {
	f := swiftSectionFixture(t, "__cstring", []byte("text\x00"))
	section := f.Section("__TEXT", "__cstring")
	section.Flags = types.CstringLiterals
	if strs, err := f.GetCStrings(); err != nil || strs["__TEXT.__cstring"]["text"] != 0x1c00 {
		t.Fatalf("strings = %v, %v", strs, err)
	}
	for _, size := range []uint64{1 << 40, 1<<64 - 1} {
		section.Size = size
		_, err := f.GetCStrings()
		requireErrorContains(t, err, "failed to read cstring data in __TEXT.__cstring")
	}
}

// The end of each of these ranges wraps to a small number in 64 bits.
func TestRangesThatWrap(t *testing.T) {
	f := swiftSectionFixture(t, "__cstring", []byte("text\x00"))
	section := f.Section("__TEXT", "__cstring")
	section.Flags = types.CstringLiterals
	section.Size = 1<<64 - 0x1000
	if got := f.FindSectionForVMAddr(0x1c02); got != section {
		t.Errorf("section at 0x1c02 = %v", got)
	}
	if text, ok := f.IsCString(0x1c02); !ok || text != "xt" {
		t.Errorf("string at 0x1c02 = %q, %t", text, ok)
	}
	for _, addr := range []uint64{0, 0xbff, 0x1bff} {
		if got := f.FindSectionForVMAddr(addr); got != nil {
			t.Errorf("section at %#x = %v", addr, got)
		}
	}

	segment := f.Segment("__LINKEDIT")
	segment.Filesz = 1<<64 - 0x1000
	if addr, err := f.getVMAddress(segment.Offset + 4); err != nil || addr != segment.Addr+4 {
		t.Errorf("address = %#x, %v, want %#x", addr, err, segment.Addr+4)
	}
}

func TestFunctionVariantCountsPastData(t *testing.T) {
	parse := func(words ...uint32) (*types.FuncVarData, error) {
		var data []byte
		for _, word := range words {
			data = binary.LittleEndian.AppendUint32(data, word)
		}
		return ParseFunctionVariants(data, binary.LittleEndian)
	}
	variants, err := parse(1, 8, 2, 1, 0x100, 0x04030201)
	if err != nil {
		t.Fatal(err)
	}
	if entries := variants.Tables[0].Entries; len(entries) != 1 ||
		entries[0].FlagBitNums != [4]uint8{1, 2, 3, 4} {
		t.Fatalf("entries = %+v", entries)
	}
	for _, tc := range []struct {
		words []uint32
		want  string
	}{
		{[]uint32{2, 8}, "offsets of 2 function variant tables take 8 bytes but 4 are left"},
		{[]uint32{1<<32 - 1, 8},
			"offsets of 4294967295 function variant tables take 17179869180 bytes but 4 are left"},
		{[]uint32{1, 8, 2, 2, 0, 0}, "2 entries take 16 bytes but 8 are left"},
		{[]uint32{1, 8, 2, 1<<29 + 1, 0, 0},
			"536870913 entries take 4294967304 bytes but 8 are left"},
		{[]uint32{1, 8, 2, 1<<32 - 1}, "4294967295 entries take 34359738360 bytes but 0 are left"},
		{[]uint32{3, 16, 16, 16, 2, 2, 0, 0, 0, 0}, // three offsets of one table
			"tables overlap: the first 3 have 6 entries of 8 bytes but the data has 40 bytes"},
	} {
		_, err := parse(tc.words...)
		requireErrorContains(t, err, tc.want)
	}
}

func TestNoteRecordCountsPastData(t *testing.T) {
	type (
		infos   = types.NoteAllImageInfos
		entry   = types.NoteAllImageInfosImageEntry
		segment = types.NoteAllImageInfosSegmentVmaddr
	)
	print := func(records ...any) string {
		var data bytes.Buffer
		for _, record := range records {
			if err := binary.Write(&data, binary.LittleEndian, record); err != nil {
				t.Fatal(err)
			}
		}
		note := &Note{Data: data.Bytes(), bo: binary.LittleEndian}
		copy(note.DataOwner[:], "all image infos")
		_, text, _ := strings.Cut(note.String(), "AllImageInfos: ")
		return text
	}
	text := segment{Name: [16]byte{'_', '_', 'T'}, VmAddr: 0x3000}
	noImage := "\n         0x0: uuid=" + types.UUID{}.String() + " ''"
	for _, tc := range []struct {
		records []any
		want    string
	}{
		{[]any{infos{InfoArrayCount: 1}, entry{SegmentCount: 1}, text, []byte("app\x00")},
			"version=0 img_count=1" + strings.Replace(noImage, "''", "'app'", 1) +
				"\n           0x3000 __T"},
		{[]any{infos{InfoArrayCount: 1<<32 - 1}, entry{}},
			"version=0 img_count=4294967295"},
		// Where the second image's segments start is unknown.
		{[]any{infos{InfoArrayCount: 2}, entry{SegmentCount: 1<<32 - 1},
			entry{SegmentCount: 1}, text}, "version=0 img_count=2" + noImage + noImage},
	} {
		if got := print(tc.records...); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

// topStringsFile has a segment of size bytes at addr whose only section holds
// strings and ends in "local", and a segment at address 0 that holds "foreign".
func topStringsFile(t *testing.T, addr, size uint64) *File {
	t.Helper()
	const foreignOffset, topOffset = 0x400, 0x1000
	segmentSize := uint32(binary.Size(types.Segment64{}))
	top := Segment{SegmentHeader: SegmentHeader{
		LoadCmd: types.LC_SEGMENT_64, Len: segmentSize + uint32(binary.Size(types.Section64{})),
		Name: "__TEXT", Addr: addr, Memsz: size, Offset: topOffset, Filesz: size, Nsect: 1,
	}}
	section := types.Section{SectionHeader: types.SectionHeader{
		Seg: "__TEXT", Name: "__swift5_reflstr", Addr: addr, Offset: topOffset, Size: size,
		Flags: types.CstringLiterals,
	}}
	foreign := Segment{SegmentHeader: SegmentHeader{
		LoadCmd: types.LC_SEGMENT_64, Len: segmentSize, Name: "__DATA",
		Memsz: 0x100, Offset: foreignOffset, Filesz: 0x100,
	}}
	header := types.FileHeader{
		Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_EXECUTE,
		NCommands: 2, SizeCommands: top.Len + foreign.Len,
	}
	data := make([]byte, topOffset+size)
	order := binary.LittleEndian
	off := header.Put(data, order)
	off += top.Put64(data[off:], order)
	off += section.Put64(data[off:], order)
	foreign.Put64(data[off:], order)
	copy(data[foreignOffset:], "foreign\x00")
	copy(data[topOffset+size-8:], "\x00\x00local\x00")
	f, err := NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The sections are read in two parts, the second of which has 8 bytes.
func TestStringSectionAtLargestAddress(t *testing.T) {
	const size = 0xa00008
	f := topStringsFile(t, 1<<64-size, size) // its last byte has the largest address
	const local = 1<<64 - 6
	strs, err := f.GetCStrings()
	if err != nil || strs["__TEXT.__swift5_reflstr"]["local"] != local {
		t.Errorf("strings = %v, %v", strs, err)
	}
	reflection, err := f.GetSwiftReflectionStrings()
	if err != nil || len(reflection) != 1 || reflection[local] != "local" {
		t.Errorf("reflection strings = %v, %v", reflection, err)
	}

	f = topStringsFile(t, 1<<64-size+8, size)
	const want = "0xa00008 bytes at address 0xffffffffff600000 are past the largest address"
	_, err = f.GetCStrings()
	requireErrorContains(t, err, want)
	_, err = f.GetSwiftReflectionStrings()
	requireErrorContains(t, err, want)

	// The whole range is checked before its first part is read.
	_, err = topStringsFile(t, 1<<64-8, 16).readAddrRange(1<<64-8, size)
	requireErrorContains(t, err, "0xa00008 bytes at address 0xfffffffffffffff8")
}

// The only descriptor is an opaque type without a parent in the last 8 bytes.
func TestSwiftColocatedTypesAtLargestAddress(t *testing.T) {
	const size = 8
	f := topStringsFile(t, 1<<64-size, size)
	f.Sections[0].Name = "__constg_swiftt"
	f.cr = types.NewCustomSectionReader(bytes.NewReader([]byte{
		0x40 | byte(swift.CDKindOpaqueType), 0, 0, 0, 0, 0, 0, 0,
	}), &types.VMAddrConverter{VMAddr2Offet: func(addr uint64) (uint64, error) {
		return addr - f.Sections[0].Addr, nil
	}}, 0, size)
	typs, err := f.GetSwiftColocateTypeDescriptors()
	if err != nil || len(typs) != 1 || typs[0].Address != 1<<64-size || typs[0].Size != size {
		t.Errorf("types = %+v, %v", typs, err)
	}
}

func TestAddressReaderWraps(t *testing.T) {
	f := topStringsFile(t, 1<<64-8, 16)
	r := &addrReaderAt{f.cr, 1<<64 - 8}
	if n, err := r.ReadAt(make([]byte, 4), 4); n != 4 || err != nil {
		t.Errorf("last bytes: n = %d, err = %v", n, err)
	}
	for _, off := range []int64{4, 8} {
		n, err := r.ReadAt(make([]byte, 8), off)
		if n != 0 {
			t.Errorf("read %d bytes at offset %d", n, off)
		}
		requireErrorContains(t, err, "are past the largest address")
	}
}

func TestVMAddressOfOffsetWraps(t *testing.T) {
	f := topStringsFile(t, 1<<64-8, 16)
	if addr, err := f.GetVMAddress(0x1007); err != nil || addr != 1<<64-1 {
		t.Errorf("address = %#x, %v", addr, err)
	}
	_, err := f.GetVMAddress(0x1008)
	requireErrorContains(t, err, "address of offset 0x1008 in segment __TEXT overflows")
}
