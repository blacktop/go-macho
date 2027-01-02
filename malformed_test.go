package macho

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/blacktop/go-macho/pkg/codesign"
	"github.com/blacktop/go-macho/types"
	swiftabi "github.com/blacktop/go-macho/types/swift"
)

// newOpcodeTestFile has one segment at address 0x1000 and file offset 0, backed
// by the pointers.
func newOpcodeTestFile(t *testing.T, pointers ...uint64) *File {
	t.Helper()
	var data []byte
	for _, pointer := range pointers {
		data = binary.LittleEndian.AppendUint64(data, pointer)
	}
	f := &File{FileTOC: FileTOC{
		FileHeader: types.FileHeader{Magic: types.Magic64},
		ByteOrder:  binary.LittleEndian,
		Loads: loads{
			&Segment{SegmentHeader: SegmentHeader{
				LoadCmd: types.LC_SEGMENT_64, Name: "__DATA", Addr: 0x1000, Memsz: 0x100,
				Filesz: 0x100,
			}},
		},
	}}
	f.cr = types.NewCustomSectionReader(bytes.NewReader(data), &types.VMAddrConverter{},
		0, int64(len(data)))
	return f
}

const threadedApply = types.BIND_OPCODE_THREADED | types.BIND_SUBOPCODE_THREADED_APPLY

func TestParseBindsMalformedOpcodes(t *testing.T) {
	const threadedBind = 1 << 62
	setTable := []byte{types.BIND_OPCODE_THREADED, 5, types.BIND_OPCODE_DO_BIND}
	setSegment := []byte{types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 0}
	for _, tc := range []struct {
		name    string
		opcodes []byte
		want    string
	}{
		{"segment out of range", []byte{types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 1, 0},
			"segment index 1 is outside the 1 segments"},
		{"bind", []byte{types.BIND_OPCODE_DO_BIND}, "before any segment"},
		{"bind add addr", []byte{types.BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB, 0}, "before any segment"},
		{"bind add addr scaled", []byte{types.BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED},
			"before any segment"},
		{"bind times skipping", []byte{types.BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB, 1, 0},
			"before any segment"},
		{"threaded apply", []byte{threadedApply}, "before any segment"},
		{"threaded ordinal", append(append(setTable, setSegment...), threadedApply),
			"bind ordinal 1 is outside the 1-entry ordinal table"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOpcodeTestFile(t, threadedBind|1)
			_, err := f.parseBinds(bytes.NewReader(tc.opcodes), types.BIND_KIND)
			requireErrorContains(t, err, tc.want)
		})
	}

	// DONE ends one lazy bind, and with it the segment.
	lazy := append(setSegment, types.BIND_OPCODE_DONE, types.BIND_OPCODE_DO_BIND)
	_, err := newOpcodeTestFile(t).parseBinds(bytes.NewReader(lazy), types.LAZY_KIND)
	requireErrorContains(t, err, "before any segment")
}

func TestParseBindsOffsets(t *testing.T) {
	opcodes := []byte{
		types.BIND_OPCODE_SET_DYLIB_SPECIAL_IMM,
		types.BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM | 1, '_', 'f', 0,
		types.BIND_OPCODE_SET_TYPE_IMM | 1,
		types.BIND_OPCODE_SET_ADDEND_SLEB, 0x7f,
		types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 0x10,
		types.BIND_OPCODE_DO_BIND,                  // 0x10
		types.BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB, 8, // 0x18
		types.BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED | 2, // 0x28
		types.BIND_OPCODE_ADD_ADDR_ULEB, 0,                // 0x40
		types.BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB, 2, 8, // 0x40, 0x50
		types.BIND_OPCODE_DO_BIND, // 0x60
		types.BIND_OPCODE_DONE,
		0xff, // not reached
	}
	binds, err := newOpcodeTestFile(t, make([]uint64, 0x20)...).parseBinds(
		bytes.NewReader(opcodes), types.BIND_KIND)
	if err != nil {
		t.Fatal(err)
	}
	want := []uint64{0x10, 0x18, 0x28, 0x40, 0x50, 0x60}
	if len(binds) != len(want) {
		t.Fatalf("binds = %+v, want offsets %#x", binds, want)
	}
	for i, bind := range binds {
		if bind != (types.Bind{
			Name: "_f", Type: 1, Kind: types.BIND_KIND, Flags: 1, Addend: -1, Segment: "__DATA",
			SegOffset: want[i], Start: 0x1000, Dylib: "this-image",
		}) {
			t.Errorf("bind %d = %+v, want offset %#x", i, bind, want[i])
		}
	}
}

func TestGetBindInfoDoesNotCachePartialBinds(t *testing.T) {
	bind := []byte{types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 0, types.BIND_OPCODE_DO_BIND,
		types.BIND_OPCODE_DONE}
	lazy := []byte{types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 9, 0, 0, 0}
	info := types.DyldInfoCmd{
		BindSize:    uint32(len(bind)),
		LazyBindOff: uint32(len(bind)), LazyBindSize: uint32(len(lazy)),
	}
	for _, cmd := range []types.LoadCmd{types.LC_DYLD_INFO, types.LC_DYLD_INFO_ONLY} {
		t.Run(cmd.String(), func(t *testing.T) {
			f := newOpcodeTestFile(t, binary.LittleEndian.Uint64(append(bind[:4:4], lazy...)))
			info.LoadCmd = cmd
			if cmd == types.LC_DYLD_INFO {
				f.Loads = append(f.Loads, &DyldInfo{DyldInfoCmd: info})
			} else {
				f.Loads = append(f.Loads, &DyldInfoOnly{DyldInfo{DyldInfoCmd: info}})
			}
			for _, call := range []string{"first", "second"} {
				binds, err := f.GetBindInfo()
				requireErrorContains(t, err, "segment index 9 is outside the 1 segments")
				if len(binds) != 0 {
					t.Errorf("%s call: binds = %+v with an error", call, binds)
				}
			}
		})
	}
}

// countingReader counts the reads that go through ReadAt.
type countingReader struct {
	types.MachoReader
	reads int
}

func (r *countingReader) ReadAt(p []byte, off int64) (int, error) {
	r.reads++
	return r.MachoReader.ReadAt(p, off)
}

func TestMalformedBindInfoIsReadOnce(t *testing.T) {
	for name, info := range map[string]types.DyldInfoCmd{
		"malformed":   {BindSize: 4},
		"unavailable": {BindOff: 0x100, BindSize: 4},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOpcodeTestFile(t, uint64(types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB|9))
			reader := &countingReader{MachoReader: f.cr}
			f.cr = reader
			info.LoadCmd = types.LC_DYLD_INFO_ONLY
			f.Loads = append(f.Loads, &DyldInfoOnly{DyldInfo{DyldInfoCmd: info}})

			first := requireNoBinds(t, f)
			for i := 0; i < 3; i++ {
				if got, ok := f.decodeDyldInfoPointer(f.fixupState(), 0x1234); ok {
					t.Errorf("pointer was decoded to %#x", got)
				}
			}
			if err := requireNoBinds(t, f); err != first || reader.reads != 1 {
				t.Errorf("err = %v after %d reads, want %v after 1", err, reader.reads, first)
			}

			f.ResetFixupsCache()
			requireNoBinds(t, f)
			if reader.reads != 2 {
				t.Errorf("%d reads after a reset, want 2", reader.reads)
			}
		})
	}
}

// requireNoBinds returns the error with which f refuses its bind info.
func requireNoBinds(t *testing.T, f *File) error {
	t.Helper()
	binds, err := f.GetBindInfo()
	if err == nil || binds != nil {
		t.Fatalf("binds = %v, err = %v, want only an error", binds, err)
	}
	return err
}

// The missing load command is not remembered, since Loads can change.
func TestMissingBindInfoIsNotCached(t *testing.T) {
	f := newOpcodeTestFile(t, uint64(types.BIND_OPCODE_DONE))
	if _, err := f.GetBindInfo(); !errors.Is(err, ErrMachODyldInfoNotFound) {
		t.Fatalf("err = %v", err)
	}
	f.Loads = append(f.Loads, &DyldInfo{DyldInfoCmd: types.DyldInfoCmd{
		LoadCmd: types.LC_DYLD_INFO, BindSize: 1}})
	if _, err := f.GetBindInfo(); err != nil {
		t.Fatalf("err = %v after adding LC_DYLD_INFO", err)
	}
}

func TestParseBindsThreadedChain(t *testing.T) {
	const bind, stride = uint64(1) << 62, uint64(1) << 51
	// A bind of ordinal 1, a rebase, and a bind of ordinal 0.
	f := newOpcodeTestFile(t, bind|stride|1, 2*stride|0x4000, 0, bind)
	binds, err := f.parseBinds(bytes.NewReader([]byte{
		types.BIND_OPCODE_THREADED, 2,
		types.BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM, 'a', 0, types.BIND_OPCODE_DO_BIND,
		types.BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM, 'b', 0, types.BIND_OPCODE_DO_BIND,
		types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 0, threadedApply,
	}), types.BIND_KIND)
	if err != nil || len(binds) != 2 {
		t.Fatalf("binds = %+v, err = %v", binds, err)
	}
	if binds[0].Name != "b" || binds[0].SegOffset != 0 ||
		binds[1].Name != "a" || binds[1].SegOffset != 24 {
		t.Fatalf("binds = %+v", binds)
	}
}

func TestParseBindsSpecialOrdinals(t *testing.T) {
	for ordinal, want := range map[int]string{
		types.BIND_SPECIAL_DYLIB_SELF:            "this-image",
		types.BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE: "main-executable",
		types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP:     "flat-namespace",
		types.BIND_SPECIAL_DYLIB_WEAK_LOOKUP:     "weak-coalesce",
	} {
		opcodes := []byte{
			types.BIND_OPCODE_SET_DYLIB_SPECIAL_IMM | byte(ordinal)&types.BIND_IMMEDIATE_MASK,
			types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 0, types.BIND_OPCODE_DO_BIND,
		}
		binds, err := newOpcodeTestFile(t).parseBinds(bytes.NewReader(opcodes), types.BIND_KIND)
		if err != nil || len(binds) != 1 || binds[0].Dylib != want {
			t.Errorf("ordinal %d: binds = %+v, err = %v, want %s", ordinal, binds, err, want)
		}
	}
}

func TestParseRebaseMalformedOpcodes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		opcodes []byte
		want    string
	}{
		{"segment out of range", []byte{types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 15, 0},
			"segment index 15 is outside the 1 segments"},
		{"imm times", []byte{types.REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1}, "before any segment"},
		{"uleb times", []byte{types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES, 1}, "before any segment"},
		{"add addr", []byte{types.REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB, 0}, "before any segment"},
		{"times skipping", []byte{types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB, 1, 0},
			"before any segment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newOpcodeTestFile(t, 0).parseRebase(bytes.NewReader(tc.opcodes))
			requireErrorContains(t, err, tc.want)
		})
	}
}

func TestParseRebaseOffsets(t *testing.T) {
	f := newOpcodeTestFile(t, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)
	rebases, err := f.parseRebase(bytes.NewReader([]byte{
		types.REBASE_OPCODE_SET_TYPE_IMM | 1,
		types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 0,
		types.REBASE_OPCODE_DO_REBASE_IMM_TIMES | 2, // 0, 1
		types.REBASE_OPCODE_ADD_ADDR_IMM_SCALED | 1, // to 3
		types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES, 1, // 3
		types.REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB, 8, // 4
		types.REBASE_OPCODE_ADD_ADDR_ULEB, 8, // to 7
		types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB, 2, 8, // 7, 9
		types.REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1, // 11
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := []uint64{0, 1, 3, 4, 7, 9, 11}
	if len(rebases) != len(want) {
		t.Fatalf("rebases = %+v, want slots %d", rebases, want)
	}
	for i, rebase := range rebases {
		if rebase != (types.Rebase{
			Type: 1, Segment: "__DATA", Start: 0x1000, Offset: want[i] * 8, Value: want[i],
		}) {
			t.Errorf("rebase %d = %+v, want slot %d", i, rebase, want[i])
		}
	}
}

func TestUndefinedSymbolRange(t *testing.T) {
	for _, tc := range []struct {
		name         string
		index, count uint32
		wantErr      bool
	}{
		{"all", 0, 2, false},
		{"none at end", 2, 0, false},
		{"index past end", 3, 0, true},
		{"count past end", 1, 2, true},
		{"sum wraps 32 bits", 1, 1<<32 - 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dysymtab := types.DysymtabCmd{
				LoadCmd: types.LC_DYSYMTAB, Iundefsym: tc.index, Nundefsym: tc.count,
			}
			dysymtab.Len = uint32(binary.Size(dysymtab))
			f := &File{FileTOC: FileTOC{}}
			f.Symtab = &Symtab{Syms: []Symbol{{Name: "_a"}, {Name: "_b"}}}
			f.Dysymtab = &Dysymtab{DysymtabCmd: dysymtab}
			syms, err := f.ImportedSymbols()
			if (err != nil) != tc.wantErr || !tc.wantErr && len(syms) != int(tc.count) {
				t.Errorf("imported symbols = %v, err = %v", syms, err)
			}

			symtab := types.SymtabCmd{LoadCmd: types.LC_SYMTAB, Nsyms: 2}
			symtab.Len = uint32(binary.Size(symtab))
			symtab.Symoff = types.FileHeaderSize64 + symtab.Len + dysymtab.Len
			symtab.Stroff = symtab.Symoff + 2*16
			symtab.Strsize = 1
			data, _ := machOImage(t, types.FileHeader{Type: types.MH_EXECUTE},
				int(symtab.Stroff+symtab.Strsize), symtab, dysymtab)
			if _, err := NewFile(bytes.NewReader(data)); (err != nil) != tc.wantErr {
				t.Errorf("NewFile err = %v", err)
			}
		})
	}
}

func TestGetFileSetFileByNamePrefersExactID(t *testing.T) {
	const suffix, folded, exact = 0x100, 0x200, 0x300
	data := make([]byte, 0x400)
	entry := func(id string, offset int, cpu types.CPU) *FilesetEntry {
		header := types.FileHeader{Magic: types.Magic64, CPU: cpu, Type: types.MH_EXECUTE}
		header.Put(data[offset:], binary.LittleEndian)
		return &FilesetEntry{EntryID: id, FilesetEntryCmd: types.FilesetEntryCmd{
			LoadCmd: types.LC_FILESET_ENTRY, FileOffset: uint64(offset),
		}}
	}
	header := types.FileHeader{Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_FILESET}
	header.Put(data, binary.LittleEndian)
	f, err := NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	f.Loads = loads{
		entry("com.example.driver.IOKit", suffix, types.CPUArm),
		entry("IOKIT", folded, types.CPUAmd64),
		entry("IOKit", exact, types.CPUArm64),
	}
	for _, tc := range []struct {
		name string
		want types.CPU
	}{
		{"IOKit", types.CPUArm64},
		{"iokit", types.CPUAmd64},
		{"DRIVER.iokit", types.CPUArm},
	} {
		got, err := f.GetFileSetFileByName(tc.name)
		if err != nil {
			t.Fatal(err)
		}
		if got.CPU != tc.want {
			t.Errorf("%s opened the %s entry, want %s", tc.name, got.CPU, tc.want)
		}
	}
	_, err = f.GetFileSetFileByName("missing")
	requireErrorContains(t, err, "fileset does NOT contain missing")
}

func TestCodeSignRejectsSignatureBeforeLinkedit(t *testing.T) {
	f, err := NewFile(bytes.NewReader(swiftContextFixture(0x2800, 0x1000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	f.Loads = append(f.Loads, &CodeSignature{CodeSignatureCmd: types.CodeSignatureCmd{
		LoadCmd: types.LC_CODE_SIGNATURE, Offset: 0x1fff,
	}})
	err = f.CodeSign(&codesign.Config{ID: "test"})
	requireErrorContains(t, err, "offset 0x1fff is before the __LINKEDIT offset 0x2000")
}

func TestGetSwiftTypesContextCycle(t *testing.T) {
	relative := func(from, to int64) uint32 { return uint32(int32(to - from)) }
	for _, tc := range []struct {
		name               string
		leafParent, parent int64
		want               string
	}{
		{"own parent", 0x2800, 0x2800, "0x2800 is its own ancestor"},
		{"leaf is parent of parent", 0x2800, 0x1900, "0x1900 is its own ancestor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := swiftContextFixture(0x2800, 0x1000, 0)
			binary.LittleEndian.PutUint32(data[0x904:], relative(0x1904, tc.leafParent))
			binary.LittleEndian.PutUint32(data[0x1804:], relative(0x2804, tc.parent))
			f, err := NewFile(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.getContextDesc(0x1900)
			requireErrorContains(t, err, tc.want)
			_, err = f.GetSwiftTypes()
			requireErrorContains(t, err, "is its own ancestor")
		})
	}
}

func TestContextDescJoinsAncestorNames(t *testing.T) {
	data := swiftContextFixture(0x2800, 0x1000, 0)
	order := binary.LittleEndian
	// Leaf -> Parent -> an anonymous context without a name -> Root.
	order.PutUint32(data[0x1804:], 0x2840-0x2804)
	order.PutUint32(data[0x1840:], 0x42)
	order.PutUint32(data[0x1844:], 0x2880-0x2844)
	order.PutUint32(data[0x1880:], 0x40)
	order.PutUint32(data[0x1888:], 0x28c0-0x2888)
	copy(data[0x18c0:], "Root\x00")
	f, err := NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := f.getContextDesc(0x1900)
	if err != nil || ctx.Name != "Leaf" || ctx.Parent != "Root.Parent" {
		t.Fatalf("context = %+v, err = %v", ctx, err)
	}
}

// swiftSectionFixture replaces the Swift types section with one that holds data.
func swiftSectionFixture(t *testing.T, name string, content []byte) *File {
	t.Helper()
	data := swiftContextFixture(0x2800, 0x1000, 0)
	section := types.Section{SectionHeader: types.SectionHeader{
		Seg: "__TEXT", Name: name, Addr: 0x1c00, Offset: 0xc00, Size: uint64(len(content)),
	}}
	command := data[types.FileHeaderSize64+binary.Size(types.Segment64{}):]
	copy(command, make([]byte, 16)) // the name can be shorter than the one it replaces
	section.Put64(command, binary.LittleEndian)
	copy(data[0xc00:], content)
	f, err := NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSwiftDynamicReplacementsForOpaqueTypes(t *testing.T) {
	var content []byte
	for _, value := range []uint32{0, 2, 10, 11, 12, 20, 21, 22} {
		content = binary.LittleEndian.AppendUint32(content, value)
	}
	size := binary.Size(swiftabi.DynamicReplacementSomeDescriptor{})
	content = content[:8+2*size]
	rep, err := swiftSectionFixture(t, "__swift5_replac2", content).
		GetSwiftDynamicReplacementInfoForOpaqueTypes()
	if err != nil {
		t.Fatal(err)
	}
	if rep.Flags != 0 || rep.NumReplacements != 2 || len(rep.Replacements) != 2 ||
		rep.Replacements[0].OriginalOpaqueTypeDesc != 10 {
		t.Fatalf("replacements = %+v", rep)
	}

	binary.LittleEndian.PutUint32(content[4:], 3)
	_, err = swiftSectionFixture(t, "__swift5_replac2", content).
		GetSwiftDynamicReplacementInfoForOpaqueTypes()
	requireErrorContains(t, err, "declares 3 replacements")

}

func TestSwiftColocateMetadataUnsupported(t *testing.T) {
	_, err := swiftSectionFixture(t, "__textg_swiftm", make([]byte, 8)).GetSwiftColocateMetadata()
	if !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("err = %v, want %v", err, errors.ErrUnsupported)
	}
}
