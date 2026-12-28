package macho

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/blacktop/go-macho/pkg/codesign"
	"github.com/blacktop/go-macho/types"
)

func section64(seg, name string, addr, size uint64, offset uint32) types.Section64 {
	sec := types.Section64{Addr: addr, Size: size, Offset: offset}
	copy(sec.Seg[:], seg)
	copy(sec.Name[:], name)
	return sec
}

func openImage(t *testing.T, r io.ReaderAt, config ...FileConfig) *File {
	t.Helper()
	f, err := NewFile(r, config...)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// exactEOFReader returns io.EOF with a read that ends at the end of its data,
// which io.ReaderAt allows and bytes.Reader does not do.
type exactEOFReader struct{ *bytes.Reader }

func (r exactEOFReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.Reader.ReadAt(p, off)
	if err == nil && off+int64(n) == r.Size() {
		err = io.EOF
	}
	return n, err
}

// requireSectionData checks that sec has the bytes at its offset in the image.
func requireSectionData(t *testing.T, sec *types.Section, image []byte) {
	t.Helper()
	want := image[sec.Offset : uint64(sec.Offset)+sec.Size]
	if got, err := sec.Data(); err != nil || !bytes.Equal(got, want) {
		t.Errorf("%s data = %x, %v; want %x", sec.Name, got, err, want)
	}
}

func requireSaved(t *testing.T, f *File, want []byte) {
	t.Helper()
	var saved bytes.Buffer
	if err := f.SaveBuffer(&saved); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved.Bytes(), want) {
		t.Errorf("saved image differs from its source (%d bytes, want %d)", saved.Len(), len(want))
	}
}

func requireExported(t *testing.T, f *File, want []byte) *File {
	t.Helper()
	got, exported := exportAndReopen(t, f, nil)
	if !bytes.Equal(exported, want) {
		t.Errorf("exported image differs from its source (%d bytes, want %d)",
			len(exported), len(want))
	}
	return got
}

// foreignSegmentImage has executable sections whose headers name a segment that
// is not the one that contains them.
func foreignSegmentImage(t *testing.T) []byte {
	t.Helper()
	const base = 0x100000000
	code := section64("__BUN", "__code", base+testPage, 0x40, testPage)
	code.Flags = types.PURE_INSTRUCTIONS | types.SOME_INSTRUCTIONS
	text := section64("__TEXT", "__jit", base+testPage+0x40, 0x40, testPage+0x40)
	text.Flags = types.PURE_INSTRUCTIONS
	rx := segment64("__RX", base+testPage, testPage, testPage, testPage, 2)
	rx.Prot, rx.Maxprot = 5, 5
	data, _ := machOImage(t, types.FileHeader{Type: types.MH_EXECUTE}, 2*testPage,
		segment64("__TEXT", base, testPage, 0, testPage, 0), rx, code, text)
	for i := testPage; i < len(data); i++ {
		data[i] = byte(i % 251)
	}
	return data
}

func TestSectionNamesForeignSegment(t *testing.T) {
	data := foreignSegmentImage(t)
	f := openImage(t, bytes.NewReader(data))
	if len(f.Sections) != 2 || !slices.Equal(f.GetSectionsForSegment("__RX"), f.Sections) {
		t.Fatalf("sections of __RX: %v, want both of %v",
			f.GetSectionsForSegment("__RX"), f.Sections)
	}
	for _, sec := range f.Sections {
		requireSectionData(t, sec, data)
		requireMapped(t, f, sec)
		last := sec.Addr + sec.Size - 1
		if got := f.FindSectionForVMAddr(last); got != sec {
			t.Errorf("section at %#x = %v, want %s", last, got, sec.Name)
		}
		if seg := f.FindSegmentForVMAddr(last); seg == nil || seg.Name != "__RX" {
			t.Errorf("segment at %#x = %v", last, seg)
		}
	}
}

// requireMapped checks the translation between the address and offset of sec.
func requireMapped(t *testing.T, f *File, sec *types.Section) {
	t.Helper()
	offset := uint64(sec.Offset)
	if got, err := f.GetOffset(sec.Addr); err != nil || got != offset {
		t.Errorf("offset of %#x = %#x, %v; want %#x", sec.Addr, got, err, offset)
	}
	if got, err := f.GetVMAddress(offset); err != nil || got != sec.Addr {
		t.Errorf("address of %#x = %#x, %v; want %#x", offset, got, err, sec.Addr)
	}
	if !f.hasFileData(sec.Addr, sec.Size) {
		t.Errorf("%s has no file data", sec.Name)
	}
}

// Every section has one segment name to look it up by, so that a caller that
// tries the name of each segment finds it, and only once.
func TestSectionLookupForeignSegment(t *testing.T) {
	f := openImage(t, bytes.NewReader(foreignSegmentImage(t)))
	code, jit := f.Sections[0], f.Sections[1]
	for _, tc := range []struct {
		segment, name string
		want          *types.Section
	}{
		{"__BUN", "__code", code},
		{"__RX", "__code", code}, // no segment is named __BUN
		{"__TEXT", "__code", nil},
		{"__TEXT", "__jit", jit},
		{"__RX", "__jit", nil}, // found in __TEXT, which exists
		{"__RX", "__none", nil},
		{"__NONE", "__code", nil},
	} {
		if got := f.Section(tc.segment, tc.name); got != tc.want {
			t.Errorf("Section(%q, %q) = %v, want %v", tc.segment, tc.name, got, tc.want)
		}
	}

	object := &File{FileTOC: FileTOC{ByteOrder: binary.LittleEndian}}
	object.AddSegment(&Segment{SegmentHeader: SegmentHeader{LoadCmd: types.LC_SEGMENT_64}})
	object.AddSection(&types.Section{SectionHeader: types.SectionHeader{
		Seg: "__TEXT", Name: "__text",
	}})
	if got := object.Section("", "__text"); got != nil {
		t.Errorf("unnamed segment of an object file: %v", got)
	}
}

// Each of two sections with one name is found once, whatever their headers say
// and whichever of their segments goes first.
func TestSectionNameCollision(t *testing.T) {
	const base = 0x100000000
	for _, tc := range []struct{ first, second, firstHeader, secondHeader string }{
		{"__DATA", "__DATA_CONST", "__DATA", "__DATA_CONST"},
		{"__DATA", "__DATA_CONST", "__DATA", "__DATA"},
		{"__DATA_CONST", "__DATA", "__DATA", "__DATA"},
		{"__DATA", "__DATA_CONST", "__DATA_CONST", "__DATA"},
		{"__DATA", "__DATA_CONST", "__DATA", "__OTHER"},
		{"__DATA", "__DATA_CONST", "__TEXT", "__TEXT"},
	} {
		data, _ := machOImage(t, types.FileHeader{Type: types.MH_EXECUTE}, 3*testPage,
			segment64("__TEXT", base, testPage, 0, testPage, 0),
			segment64(tc.first, base+testPage, testPage, testPage, testPage, 1),
			section64(tc.firstHeader, "__cfstring", base+testPage, 32, testPage),
			segment64(tc.second, base+2*testPage, testPage, 2*testPage, testPage, 1),
			section64(tc.secondHeader, "__cfstring", base+2*testPage, 32, 2*testPage))
		for i, text := range []string{"A", "B"} {
			putCFString(data[(i+1)*testPage:], base+uint64(i+1)*testPage, text)
		}
		f := openImage(t, bytes.NewReader(data))
		got, err := f.GetCFStrings()
		if err != nil {
			t.Fatal(err)
		}
		var texts []string
		for _, s := range got {
			texts = append(texts, s.Name)
		}
		slices.Sort(texts)
		if !slices.Equal(texts, []string{"A", "B"}) {
			t.Errorf("%+v: got %q", tc, texts)
		}
	}
}

// Two headers can take the names of three segments, so that no segment name is left
// to look up the third section by.
func TestCFStringsOfThreeCollidingSections(t *testing.T) {
	const base = 0x100000000
	segments := []string{"__DATA", "__DATA_CONST", "__AUTH_CONST"}
	for _, headers := range [][]string{
		{"__DATA", "__DATA", "__DATA_CONST"},
		{"__DATA", "__DATA", "__AUTH_CONST"},
		{"__DATA", "__DATA", "__DATA"},
		{"__DATA_CONST", "__AUTH_CONST", "__DATA"},
		segments,
	} {
		commands := []any{segment64("__TEXT", base, testPage, 0, testPage, 0)}
		for i, header := range headers {
			offset := uint64(i+1) * testPage
			commands = append(commands,
				segment64(segments[i], base+offset, testPage, offset, testPage, 1),
				section64(header, "__cfstring", base+offset, 32, uint32(offset)))
		}
		data, _ := machOImage(t, types.FileHeader{Type: types.MH_EXECUTE}, 4*testPage, commands...)
		for i, text := range []string{"A", "B", "C"} {
			putCFString(data[(i+1)*testPage:], base+uint64(i+1)*testPage, text)
		}
		got, err := openImage(t, bytes.NewReader(data)).GetCFStrings()
		if err != nil {
			t.Fatal(err)
		}
		var texts []string
		for _, s := range got {
			texts = append(texts, s.Name)
		}
		if !slices.Equal(texts, []string{"A", "B", "C"}) {
			t.Errorf("%q: got %q", headers, texts)
		}
	}
}

// putCFString writes a record at the start of page, which is at addr, and its text.
func putCFString(page []byte, addr uint64, text string) {
	binary.LittleEndian.PutUint64(page[8:], 0x7c8) // ASCII
	binary.LittleEndian.PutUint64(page[16:], addr+0x100)
	binary.LittleEndian.PutUint64(page[24:], uint64(len(text)))
	copy(page[0x100:], text)
}

// An object file has one segment, which has no name.
func TestCFStringsOfObjectFile(t *testing.T) {
	data, _ := machOImage(t, types.FileHeader{Type: types.MH_OBJECT}, 2*testPage,
		segment64("", 0, testPage, testPage, testPage, 1),
		section64("__DATA", "__cfstring", 0, 32, testPage))
	putCFString(data[testPage:], 0, "A")
	got, err := openImage(t, bytes.NewReader(data)).GetCFStrings()
	if err != nil || len(got) != 0 {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestExportKeepsForeignSegmentNames(t *testing.T) {
	data := foreignSegmentImage(t)
	f := openImage(t, bytes.NewReader(data))
	requireExported(t, f, data)
	requireSaved(t, f, data)
}

// A new layout moves the sections with the segment that contains them.
func TestRelayoutMovesForeignSections(t *testing.T) {
	f := openImage(t, bytes.NewReader(foreignSegmentImage(t)))
	segMap := f.createContiguousSegmentMap(0x200000000)
	loads, err := f.optimizeLoadCommands(segMap, false)
	if err != nil {
		t.Fatal(err)
	}
	moved := loads[1].(*Segment)
	for i, sec := range moved.sections {
		source := f.Sections[i]
		if sec.Seg != source.Seg || sec.Addr-moved.Addr != source.Addr-0x100004000 ||
			uint64(sec.Offset)-moved.Offset != uint64(source.Offset)-testPage {
			t.Errorf("moved section %v, was %v", sec, source)
		}
	}
}

const (
	linkeditAddr = 0x100004000
	dwarfSize    = 0x1a0
)

// unmappedDWARFImage is laid out like a Go binary whose __DWARF is at addr but
// takes up no memory. Its __LINKEDIT, like that of Go, ends the file.
func unmappedDWARFImage(t *testing.T, addr uint64) []byte {
	t.Helper()
	const tail = 0x123
	abbrev := []byte{1, 0x11, 0, 3, 8, 0, 0, 0} // DW_TAG_compile_unit with a DW_AT_name string
	info := []byte{12, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1, 'g', 'o', 0, 0}
	data, _ := machOImage(t, types.FileHeader{Type: types.MH_EXECUTE}, 2*testPage+tail,
		segment64("__TEXT", 0x100000000, testPage, 0, testPage, 0),
		segment64("__DWARF", addr, 0, testPage, dwarfSize, 2),
		section64("__DWARF", "__debug_abbrev", addr, uint64(len(abbrev)), testPage),
		section64("__DWARF", "__debug_info", addr+0x80, uint64(len(info)), testPage+0x80),
		segment64("__LINKEDIT", linkeditAddr, testPage, 2*testPage, tail, 0),
	)
	copy(data[testPage:], abbrev)
	copy(data[testPage+0x80:], info)
	for i := 2 * testPage; i < len(data); i++ {
		data[i] = 0xee
	}
	return data
}

// forEachUnmappedDWARF opens the image with each address that __DWARF can have
// (Go gives it the address of __LINKEDIT) and through each kind of reader.
func forEachUnmappedDWARF(t *testing.T, test func(*testing.T, *File, []byte)) {
	for _, addr := range []uint64{0, linkeditAddr} {
		data := unmappedDWARFImage(t, addr)
		own := openImage(t, bytes.NewReader(data))
		for name, f := range map[string]*File{
			"own reader":    own,
			"custom reader": openImage(t, bytes.NewReader(data), FileConfig{CacheReader: own.cr}),
			"exact EOF":     openImage(t, exactEOFReader{bytes.NewReader(data)}),
		} {
			t.Run(fmt.Sprintf("%#x %s", addr, name), func(t *testing.T) { test(t, f, data) })
		}
	}
}

func TestUnmappedSegmentSections(t *testing.T) {
	forEachUnmappedDWARF(t, func(t *testing.T, f *File, data []byte) {
		for _, sec := range f.GetSectionsForSegment("__DWARF") {
			requireSectionData(t, sec, data)
			if got := f.FindSectionForVMAddr(sec.Addr); got != nil {
				t.Errorf("%s is at address %#x", got.Name, sec.Addr)
			}
			if got, err := f.GetVMAddress(uint64(sec.Offset)); err == nil {
				t.Errorf("%s is mapped at %#x", sec.Name, got)
			}
		}
		if got, err := f.GetVMAddress(2 * testPage); err != nil || got != linkeditAddr {
			t.Errorf("__LINKEDIT address = %#x, %v", got, err)
		}
	})
}

func TestUnmappedSegmentDWARF(t *testing.T) {
	forEachUnmappedDWARF(t, func(t *testing.T, f *File, _ []byte) {
		dwarf, err := f.DWARF()
		if err != nil {
			t.Fatal(err)
		}
		unit, err := dwarf.Reader().Next()
		if err != nil || unit == nil || len(unit.Field) != 1 || unit.Field[0].Val != "go" {
			t.Errorf("compile unit = %v, %v", unit, err)
		}
	})
}

// The address of a section in an unmapped segment is that of other data, so it
// must not be read there if its file offset is wrong.
func TestUnmappedSegmentSectionOutOfRange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset uint32
		size   uint64
		flags  types.SectionFlag
		want   string
		err    bool
	}{
		{"start", testPage, 4, 0, "dwrf", false},
		{"end", testPage + dwarfSize - 4, 4, 0, "last", false},
		{"before", testPage - 1, 4, 0, "", true},
		{"no offset", 0, 4, 0, "", true},
		{"across end", testPage + dwarfSize - 1, 4, 0, "", true},
		{"at end", testPage + dwarfSize, 4, 0, "", true},
		{"in __LINKEDIT", 2 * testPage, 4, 0, "", true},
		{"huge", testPage, 1<<63 - 1, 0, "", true},
		{"empty at end", testPage + dwarfSize, 0, 0, "", false},
		{"empty without offset", 0, 0, 0, "", false},
		{"zero fill", 0, 4, types.Zerofill, "link", false},
	} {
		sec := section64("__DWARF", "__debug_str", linkeditAddr, tc.size, tc.offset)
		sec.Flags = tc.flags
		data, _ := machOImage(t, types.FileHeader{Type: types.MH_EXECUTE}, 3*testPage,
			segment64("__TEXT", 0x100000000, testPage, 0, testPage, 0),
			segment64("__DWARF", linkeditAddr, 0, testPage, dwarfSize, 1), sec,
			segment64("__LINKEDIT", linkeditAddr, testPage, 2*testPage, testPage, 0))
		copy(data[testPage:], "dwrf")
		copy(data[testPage+dwarfSize-4:], "last")
		copy(data[2*testPage:], "link")
		own := openImage(t, bytes.NewReader(data))
		custom := openImage(t, bytes.NewReader(data), FileConfig{CacheReader: own.cr})
		for _, f := range []*File{own, custom} {
			got, err := f.Sections[0].Data()
			if (err != nil) != tc.err || string(got) != tc.want {
				t.Errorf("%s: data = %q, %v", tc.name, got, err)
			}
			if tc.err {
				got, err = io.ReadAll(io.LimitReader(f.Sections[0].Open(), 4))
				if err == nil || len(got) != 0 {
					t.Errorf("%s: read %q, %v", tc.name, got, err)
				}
			}
		}
	}
}

func TestUnmappedSegmentSection32(t *testing.T) {
	seg := types.Segment32{
		LoadCmd: types.LC_SEGMENT, Addr: 0x4000, Offset: 0x180, Filesz: 4, Nsect: 1,
	}
	sec := types.Section32{Addr: 0x4000, Size: 4, Offset: 0x180}
	copy(seg.Name[:], "__DWARF")
	copy(sec.Seg[:], "__DWARF")
	copy(sec.Name[:], "__debug_str")
	seg.Len = uint32(binary.Size(seg) + binary.Size(sec))
	data, err := buildSyntheticSectionMacho(types.FileHeader{
		Magic: types.Magic32, CPU: types.CPUI386, Type: types.MH_EXECUTE,
		NCommands: 1, SizeCommands: seg.Len,
	}, seg, sec)
	if err != nil {
		t.Fatal(err)
	}
	data = append(append(data, make([]byte, 0x180-len(data))...), "str\x00"...)
	got, err := openImage(t, bytes.NewReader(data)).Sections[0].Data()
	if err != nil || string(got) != "str\x00" {
		t.Fatalf("data = %q, %v", got, err)
	}
}

func TestUnmappedSegmentRoundTrip(t *testing.T) {
	forEachUnmappedDWARF(t, func(t *testing.T, f *File, data []byte) {
		source := f.Segment("__DWARF")
		got := requireExported(t, f, data)
		if seg := got.Segment("__DWARF"); seg.Memsz != 0 || seg.Addr != source.Addr ||
			seg.Offset != source.Offset || seg.Filesz != source.Filesz {
			t.Errorf("exported %v, want %v", seg, source)
		}
		if _, err := got.DWARF(); err != nil {
			t.Error(err)
		}
		requireSaved(t, f, data)
	})
}

// A layout that moves the other segments moves only the data of an unmapped one.
func TestUnmappedSegmentRelayout(t *testing.T) {
	forEachUnmappedDWARF(t, func(t *testing.T, f *File, data []byte) {
		source := f.Segment("__DWARF")
		segMap := f.createContiguousSegmentMap(0x200000000)
		segMap[0].Grow(testPage)
		segMap.RefreshLayout()
		loads, err := f.optimizeLoadCommands(segMap, false)
		if err != nil {
			t.Fatal(err)
		}
		seg := loads[1].(*Segment)
		if seg.Memsz != 0 || seg.Addr != source.Addr || seg.Offset != 2*testPage {
			t.Fatalf("moved %v, was %v", seg, source)
		}
		for i, sec := range seg.sections {
			was := source.sections[i]
			if sec.Addr != was.Addr || sec.Offset != was.Offset+testPage {
				t.Errorf("moved %v, was %v", sec, was)
			}
		}
	})
}

// An unmapped segment does not claim an address at which a later one ends.
func TestRemapAddressSkipsUnmappedSegment(t *testing.T) {
	const end = 0x100008000
	data, _ := machOImage(t, types.FileHeader{Type: types.MH_EXECUTE}, 3*testPage,
		segment64("__TEXT", 0x100000000, testPage, 0, testPage, 0),
		segment64("__DWARF", end, 0, 2*testPage, dwarfSize, 0),
		segment64("__DATA", end-testPage, testPage, testPage, testPage, 0),
	)
	segMap := openImage(t, bytes.NewReader(data)).createContiguousSegmentMap(0x200000000)
	const want = 0x200000000 + 2*testPage // the end of __DATA
	if got, err := segMap.RemapAddress(end); err != nil || got != want {
		t.Errorf("end of __DATA = %#x, %v; want %#x", got, err, uint64(want))
	}
	if got, err := segMap[1:2].RemapAddress(end); err == nil {
		t.Errorf("address of __DWARF alone = %#x", got)
	}
}

// An empty section can start where its segment ends, which is not an address of
// the segment.
func TestEmptySwiftSectionAtSegmentEnd(t *testing.T) {
	const base = 0x100000000
	for name, read := range map[string]func(*File) error{
		"__swift5_builtin": onlyError((*File).GetSwiftBuiltinTypes),
		"__swift5_reflstr": onlyError((*File).GetSwiftReflectionStrings),
		"__swift5_fieldmd": onlyError((*File).GetSwiftFields),
		"__swift5_assocty": onlyError((*File).GetSwiftAssociatedTypes),
		"__swift5_protos":  onlyError((*File).GetSwiftProtocols),
		"__swift5_proto":   onlyError((*File).GetSwiftProtocolConformances),
		"__swift5_capture": onlyError((*File).GetSwiftClosures),
	} {
		data, _ := machOImage(t, types.FileHeader{Type: types.MH_EXECUTE}, testPage,
			segment64("__TEXT", base, testPage, 0, testPage, 1),
			section64("__TEXT", name, base+testPage, 0, testPage))
		if err := read(openImage(t, bytes.NewReader(data))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The size of a segment is only what the image declares.
func TestSegmentSizePastFile(t *testing.T) {
	for _, tc := range []struct {
		segment     string
		flags       types.HeaderFlag
		memsz, size uint64
	}{
		{"__DATA", 0, testPage + 1, testPage + 1},
		{"__DATA", 0, 1 << 62, 1 << 62},
		{"__DATA", 0, 1<<63 - 1, 1<<63 - 1},
		{"__DWARF", 0, 0, testPage + 1},
		{"__DWARF", 0, 0, 1<<63 - 1},
		{"__LINKEDIT", types.DylibInCache, 1 << 62, 1 << 62},
	} {
		header := types.FileHeader{Type: types.MH_DYLIB, Flags: tc.flags}
		data, _ := machOImage(t, header, 2*testPage,
			segment64("__TEXT", 0x100000000, testPage, 0, testPage, 0),
			segment64(tc.segment, linkeditAddr, tc.memsz, testPage, tc.size, 0),
		)
		own := openImage(t, bytes.NewReader(data))
		custom := openImage(t, bytes.NewReader(data), FileConfig{CacheReader: own.cr})
		want := fmt.Sprintf("segment %s declares %#x bytes of data", tc.segment, tc.size)
		for _, f := range []*File{own, custom} {
			requireErrorContains(t, f.SaveBuffer(new(bytes.Buffer)), want)
			path := filepath.Join(t.TempDir(), "exported")
			requireErrorContains(t, f.Export(path, nil, 0, nil), want)
		}
	}

	f := &File{customAddressReader: true}
	segment := &Segment{SegmentHeader: SegmentHeader{Addr: 1<<64 - testPage, Memsz: testPage}}
	requireErrorContains(t, f.checkSegmentData(segment, testPage+1), "past the largest address")
}

// A segment grows by the stubs for __auth_got, whose size is also only declared.
func TestExportAuthGOTSizePastFile(t *testing.T) {
	const got = authGOTAddr
	for _, tc := range []struct{ size, linkedit uint64 }{
		{1 << 40, got + testPage},
		{1 << 62, got + testPage},
		// Past a hole, __LINKEDIT has data for the last slot.
		{testPage + 8, got + testPage},
		{8 << 20, got + 8<<20 - testPage},
		{1 << 62, got + 1<<62 - testPage},
	} {
		data := authGOTImage(t, tc.size, tc.linkedit)
		own := openImage(t, bytes.NewReader(data))
		custom := openImage(t, bytes.NewReader(data), FileConfig{CacheReader: own.cr})
		for _, f := range []*File{own, custom} {
			var err error
			allocated := allocatedBy(func() {
				err = f.Export(filepath.Join(t.TempDir(), "exported"), nil, 0, nil,
					WithReferences([]*types.SplitInfoEntry{{}}))
			})
			want := fmt.Sprintf("section __DATA_CONST.__auth_got declares %#x", tc.size)
			requireErrorContains(t, err, want)
			if allocated > 1<<20 {
				t.Errorf("%+v: allocated %#x bytes", tc, allocated)
			}
		}
	}
}

// The slots of __auth_got must exist in the segment that contains the section, and
// not in another one that has data at the address.
func TestExportAuthGOTOutsideItsSegment(t *testing.T) {
	const linkedit = authGOTAddr + 1<<40
	refs := WithReferences([]*types.SplitInfoEntry{{
		Kind:         types.DYLD_CACHE_ADJ_V2_POINTER_64,
		SourceVmAddr: authGOTAddr - 2*testPage + 0x800,
		TargetVmAddr: authGOTAddr - 2*testPage + 0x808,
	}})
	for _, tc := range []struct {
		segment    string // that the header of the section names
		addr, size uint64
		ok         bool
	}{
		{"__DATA_CONST", authGOTAddr, testPage, true},
		{"__OTHER", authGOTAddr, testPage, true},
		{"__DATA_CONST", authGOTAddr + testPage - 8, 8, true},
		{"__DATA_CONST", linkedit, testPage, false},
		{"__OTHER", linkedit, testPage, false},
		{"__DATA_CONST", authGOTAddr - testPage, testPage, false}, // in __TEXT_EXEC
		{"__DATA_CONST", authGOTAddr - 8, 16, false},
		{"__DATA_CONST", authGOTAddr + testPage - 8, 16, false},
	} {
		data := authGOTImage(t, tc.size, linkedit, emptySymtabs(3*testPage)...)
		sec := section64(tc.segment, "__auth_got", tc.addr, tc.size, 2*testPage)
		at := bytes.Index(data, []byte("__auth_got"))
		var record bytes.Buffer
		if err := binary.Write(&record, binary.LittleEndian, sec); err != nil {
			t.Fatal(err)
		}
		copy(data[at:], record.Bytes())
		f := openImage(t, bytes.NewReader(data))
		path := filepath.Join(t.TempDir(), "exported")
		err := f.Export(path, nil, 0, nil, refs)
		if !tc.ok {
			requireErrorContains(t, err, "__auth_got declares")
			continue
		}
		if err != nil {
			t.Errorf("%+v: %v", tc, err)
			continue
		}
		exported, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		out := openImage(t, bytes.NewReader(exported))
		got, owner := out.Section("__DATA_CONST", "__auth_got"), out.Segment("__DATA_CONST")
		if got.Addr-owner.Addr != tc.addr-authGOTAddr {
			t.Errorf("%+v: exported at %#x, in a segment at %#x", tc, got.Addr, owner.Addr)
		}
	}
}

const authGOTAddr = 0x100008000

// emptySymtabs returns the symbol table commands, without symbols, that an export
// needs. offset is that of __LINKEDIT.
func emptySymtabs(offset uint32) []any {
	return []any{
		types.SymtabCmd{
			LoadCmd: types.LC_SYMTAB, Len: uint32(binary.Size(types.SymtabCmd{})),
			Symoff: offset, Stroff: offset,
		},
		types.DysymtabCmd{
			LoadCmd: types.LC_DYSYMTAB, Len: uint32(binary.Size(types.DysymtabCmd{})),
		},
	}
}

// authGOTImage has a page of __auth_got data, of which the section declares size
// bytes, and __LINKEDIT at the address linkedit.
func authGOTImage(t *testing.T, size, linkedit uint64, commands ...any) []byte {
	t.Helper()
	const base = authGOTAddr - 2*testPage
	header := types.FileHeader{Type: types.MH_KEXT_BUNDLE, Flags: types.DylibInCache}
	commands = append([]any{
		segment64("__TEXT", base, testPage, 0, testPage, 0),
		segment64("__TEXT_EXEC", base+testPage, testPage, testPage, testPage, 1),
		section64("__TEXT_EXEC", "__auth_stubs", base+testPage, 0, 0),
		segment64("__DATA_CONST", authGOTAddr, testPage, 2*testPage, testPage, 1),
		section64("__DATA_CONST", "__auth_got", authGOTAddr, size, 2*testPage),
		segment64("__LINKEDIT", linkedit, testPage, 3*testPage, testPage, 0),
	}, commands...)
	data, _ := machOImage(t, header, 4*testPage, commands...)
	return data
}

// allocatedBy returns the number of bytes that run allocates.
func allocatedBy(run func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// All slots of a full __auth_got get a stub.
func TestExportLayoutFitsAuthStubs(t *testing.T) {
	f := openImage(t, bytes.NewReader(authGOTImage(t, testPage, authGOTAddr+1<<40)))
	segMap, _, _, err := f.createExportFileLayout(0, true)
	if err != nil {
		t.Fatal(err)
	}
	exec, _ := segMap.Lookup("__TEXT_EXEC")
	if got := exec.New.Size(false); got != 3*testPage { // 0x4000/8 slots of 16 bytes
		t.Errorf("__TEXT_EXEC has %#x bytes", got)
	}
	if end, err := segMap.dataEnd(); err != nil || end != 6*testPage {
		t.Errorf("data ends at %#x, %v", end, err)
	}
}

func TestAuthStubsTooLargeToExport(t *testing.T) {
	f := openImage(t, bytes.NewReader(authGOTImage(t, testPage, authGOTAddr+testPage)))
	segMap := f.createContiguousSegmentMap(0)
	segMap[1].OrigFilesz = 1<<63 - 1
	requireErrorContains(t, f.resizeAuthStubs(segMap), "cannot grow")
}

func TestExportDataEndOverflow(t *testing.T) {
	const half = 1 << 62
	segment := func(start, end uint64) segMapInfo {
		return segMapInfo{Name: "__DATA", New: segInfo{Start: start, End: end}, OrigFilesz: 1}
	}
	empty := segment(1<<63, 1<<63)
	empty.OrigFilesz = 0
	if end, err := (exportSegMap{segment(0, 8), empty}).dataEnd(); err != nil || end != 8 {
		t.Errorf("data ends at %#x, %v", end, err)
	}
	for _, segMap := range []exportSegMap{
		{segment(0, half), segment(half, 1<<63)},
		{segment(0, half), segment(half, half-1)},
		{segment(0, half), segment(0, half)},
	} {
		_, err := segMap.dataEnd()
		requireErrorContains(t, err, "cannot be at file offsets")
	}
}

// shortLinkeditImage has the first exists bytes of a __LINKEDIT that declares size.
func shortLinkeditImage(
	t *testing.T, header types.FileHeader, exists int, size uint64, commands ...any,
) []byte {
	t.Helper()
	commands = append([]any{
		segment64("__TEXT", 0x100000000, testPage, 0, testPage, 0),
		segment64("__LINKEDIT", linkeditAddr, size, testPage, size, 0),
	}, commands...)
	data, _ := machOImage(t, header, testPage+exists, commands...)
	for i := testPage; i < len(data); i++ {
		data[i] = 0xee
	}
	return data
}

// The memory for an export depends on the data that a cache has, and not on the
// size that __LINKEDIT declares.
func TestExportCacheLinkeditSizePastFile(t *testing.T) {
	header := types.FileHeader{Type: types.MH_DYLIB, Flags: types.DylibInCache}
	after := segment64("__AFTER", 0x300000000, testPage, 0, testPage, 0)
	commands := append(emptySymtabs(testPage), after)
	for _, size := range []uint64{16 << 20, 1<<32 - 1} {
		for _, exists := range []int{1, 64 << 10, 64<<10 + 1, 300 << 10} {
			data := shortLinkeditImage(t, header, exists, size, commands...)
			own := openImage(t, bytes.NewReader(data))
			custom := openImage(t, bytes.NewReader(data), FileConfig{CacheReader: own.cr})
			for _, f := range []*File{own, custom} {
				allocated := allocatedBy(func() { requireShortLinkedit(t, f, data) })
				if allocated > 8<<20 {
					t.Errorf("%#x of %#x bytes: allocated %#x bytes", exists, size, allocated)
				}
			}
		}
	}
}

// requireShortLinkedit exports f, whose __AFTER follows a __LINKEDIT that has the
// data of image after its first page.
func requireShortLinkedit(t *testing.T, f *File, image []byte) {
	t.Helper()
	segMap, header, loadData, err := f.createExportFileLayout(0, false)
	if err != nil {
		t.Fatal(err)
	}
	exported, _, err := f.createExportFile(segMap, header, loadData)
	if err != nil {
		t.Fatal(err)
	}
	end := pageAlign(uint64(len(image)), testPage)
	if uint64(len(exported)) != end+testPage {
		t.Errorf("exported %#x bytes, want %#x", len(exported), end+testPage)
	}
	if !bytes.Equal(exported[testPage:len(image)], image[testPage:]) {
		t.Error("the part of __LINKEDIT that exists was not copied")
	}
	if !bytes.Equal(exported[end:], image[:testPage]) {
		t.Error("the segment after __LINKEDIT was not copied")
	}
	if err := f.Export(filepath.Join(t.TempDir(), "exported"), nil, 0, nil); err != nil {
		t.Error(err)
	}
}

// A payload in the part of __LINKEDIT that does not exist is not made up.
func TestExportCacheLinkeditMissingPayload(t *testing.T) {
	header := types.FileHeader{Type: types.MH_DYLIB, Flags: types.DylibInCache}
	data := shortLinkeditImage(t, header, 0x100, 0x10000, types.LinkEditDataCmd{
		LoadCmd: types.LC_DYLD_EXPORTS_TRIE,
		Len:     uint32(binary.Size(types.LinkEditDataCmd{})),
		Offset:  testPage + 0x5000, Size: 0x10,
	})
	path := filepath.Join(t.TempDir(), "exported")
	err := openImage(t, bytes.NewReader(data)).Export(path, nil, 0, nil)
	requireErrorContains(t, err, "LC_DYLD_EXPORTS_TRIE")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("exported file: %v", err)
	}
}

// The end of the last page of __LINKEDIT and the segment that follows it in the
// exported file do not stand in for a payload that the cache does not have.
func TestExportCacheLinkeditPayloadBounds(t *testing.T) {
	const exists = 0x100
	header := types.FileHeader{Type: types.MH_DYLIB, Flags: types.DylibInCache}
	after := segment64("__AFTER", 0x300000000, testPage, 0, testPage, 0)
	for _, tc := range []struct {
		cmd          types.LoadCmd
		offset, size uint32 // offset is in __LINKEDIT
		ok           bool
	}{
		{types.LC_FUNCTION_VARIANTS, 0, exists, true},
		{types.LC_FUNCTION_VARIANTS, exists - 16, 16, true},
		{types.LC_FUNCTION_VARIANTS, exists - 8, 16, false},
		{types.LC_FUNCTION_VARIANTS, testPage, 16, false}, // where __AFTER goes
		{types.LC_FUNCTION_VARIANTS, testPage, 0, true},
		{types.LC_DYLD_EXPORTS_TRIE, exists, 16, false},
		{types.LC_DYLD_EXPORTS_TRIE, 0x500, 16, false},
	} {
		for _, last := range [][]any{nil, {after}} {
			commands := append(emptySymtabs(testPage), last...)
			commands = append(commands, types.LinkEditDataCmd{
				LoadCmd: tc.cmd, Len: uint32(binary.Size(types.LinkEditDataCmd{})),
				Offset: testPage + tc.offset, Size: tc.size,
			})
			data := shortLinkeditImage(t, header, exists, 0x10000, commands...)
			f := openImage(t, bytes.NewReader(data))
			if !tc.ok {
				err := f.Export(filepath.Join(t.TempDir(), "exported"), nil, 0, nil)
				requireErrorContains(t, err, tc.cmd.String()+" data at")
				continue
			}
			out, exported := exportAndReopen(t, f, nil)
			got := out.FunctionVariants()
			want := bytes.Repeat([]byte{0xee}, int(tc.size))
			if !bytes.Equal(exported[got.Offset:got.Offset+got.Size], want) {
				t.Errorf("%+v: wrong payload", tc)
			}
		}
	}
}

// Every payload that the export of a cache image reads is checked, and no other one.
func TestCheckCachePayloads(t *testing.T) {
	const exists, declared = 0x100, 0x10000
	segMap := exportSegMap{{
		Name:       "__LINKEDIT",
		Old:        segInfo{Start: testPage, End: testPage + declared},
		OrigFilesz: exists,
	}}
	check := func(load Load) error {
		f := &File{FileTOC: FileTOC{Loads: loads{load}}}
		f.Magic = types.Magic64
		return f.checkCachePayloads(segMap)
	}
	for name, load := range payloadsAt(testPage + exists - 16) {
		if err := check(load); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	const missingByte = testPage + exists - 15
	for name, load := range payloadsAt(missingByte) {
		if err := check(load); err == nil {
			t.Errorf("%s: no error for the missing byte", name)
		}
	}
	for _, load := range []Load{
		&DyldChainedFixups{LinkEditData{LinkEditDataCmd: types.LinkEditDataCmd{
			Offset: missingByte, Size: 16,
		}}},
		&SplitInfo{SegmentSplitInfoCmd: types.SegmentSplitInfoCmd{
			Offset: missingByte, Size: 16,
		}},
	} {
		if err := check(load); err != nil {
			t.Errorf("%T: %v", load, err)
		}
	}
}

// payloadsAt returns load commands that each have one payload, of 16 bytes at offset.
func payloadsAt(offset uint32) map[string]Load {
	data := LinkEditData{LinkEditDataCmd: types.LinkEditDataCmd{Offset: offset, Size: 16}}
	info := func(cmd types.DyldInfoCmd) DyldInfo { return DyldInfo{DyldInfoCmd: cmd} }
	rebase := info(types.DyldInfoCmd{RebaseOff: offset, RebaseSize: 16})
	return map[string]Load{
		"symbols": &Symtab{SymtabCmd: types.SymtabCmd{Symoff: offset, Nsyms: 1}},
		"strings": &Symtab{SymtabCmd: types.SymtabCmd{Stroff: offset, Strsize: 16}},
		"indirect symbols": &Dysymtab{DysymtabCmd: types.DysymtabCmd{
			Indirectsymoff: offset, Nindirectsyms: 4,
		}},
		"rebase":    &rebase,
		"bind":      &DyldInfoOnly{info(types.DyldInfoCmd{BindOff: offset, BindSize: 16})},
		"weak bind": &DyldInfoOnly{info(types.DyldInfoCmd{WeakBindOff: offset, WeakBindSize: 16})},
		"lazy bind": &DyldInfoOnly{info(types.DyldInfoCmd{LazyBindOff: offset, LazyBindSize: 16})},
		"exports":   &DyldInfoOnly{info(types.DyldInfoCmd{ExportOff: offset, ExportSize: 16})},
		"signature": &CodeSignature{CodeSignatureCmd: types.CodeSignatureCmd{
			Offset: offset, Size: 16,
		}},
		"data in code": &DataInCode{DataInCodeCmd: types.DataInCodeCmd{
			Offset: offset, Size: 16,
		}},
		"exports trie":    &DyldExportsTrie{data},
		"function starts": &FunctionStarts{data},
		"variants":        &FunctionVariants{LinkEditData: data},
		"variant fixups":  &FunctionVariantFixups{LinkEditData: data},
		"lazy load":       &LazyLoadDylibInfo{LinkEditData: data},
	}
}

// A read error is not the end of a cache file.
func TestExportCacheLinkeditReadError(t *testing.T) {
	header := types.FileHeader{Type: types.MH_DYLIB, Flags: types.DylibInCache}
	data := shortLinkeditImage(t, header, 0x100, 0x200)
	f := openImage(t, brokenEndReader{bytes.NewReader(data)})
	err := f.Export(filepath.Join(t.TempDir(), "exported"), nil, 0, nil)
	want := "failed to read segment __LINKEDIT data: " + io.ErrClosedPipe.Error()
	requireErrorContains(t, err, want)
}

// brokenEndReader fails to read past the end of its data.
type brokenEndReader struct{ *bytes.Reader }

func (r brokenEndReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.Reader.ReadAt(p, off)
	if err == io.EOF {
		err = io.ErrClosedPipe
	}
	return n, err
}

// The place of a new signature depends on the size that __LINKEDIT declares.
func TestCodeSignLinkeditSizePastFile(t *testing.T) {
	header := types.FileHeader{Type: types.MH_EXECUTE}
	for _, tc := range []struct {
		size uint64
		want string
	}{
		{2, "file ends before the code signature"},
		{16 << 20, "file ends before the code signature"},
		{1<<32 - testPage - 8, "file ends before the code signature"},
		{1<<32 - testPage - 7, "past the largest code signature offset"},
		{1<<32 + 1, "past the largest code signature offset"},
		{1<<63 - 1, "past the largest code signature offset"},
	} {
		f := openImage(t, bytes.NewReader(shortLinkeditImage(t, header, 1, tc.size)))
		var err error
		allocated := allocatedBy(func() { err = f.CodeSign(&codesign.Config{ID: "test"}) })
		requireErrorContains(t, err, tc.want)
		if allocated > 1<<20 {
			t.Errorf("size %#x: allocated %#x bytes", tc.size, allocated)
		}
	}

	// An existing signature can also be declared far past the data.
	f := openImage(t, bytes.NewReader(shortLinkeditImage(t, header, 1, 1)))
	f.AddLoad(&CodeSignature{CodeSignatureCmd: types.CodeSignatureCmd{
		LoadCmd: types.LC_CODE_SIGNATURE, Offset: 64 << 20,
	}})
	requireErrorContains(t, f.CodeSign(&codesign.Config{ID: "test"}), "file ends before")
}

// The end of the data is padded to align the signature, past the end of the file.
func TestCodeSignPadsLinkedit(t *testing.T) {
	data := shortLinkeditImage(t, types.FileHeader{Type: types.MH_EXECUTE}, 1, 1)
	f := openImage(t, bytes.NewReader(data))
	if err := f.CodeSign(&codesign.Config{ID: "test"}); err != nil {
		t.Fatal(err)
	}
	var saved bytes.Buffer
	if err := f.SaveBuffer(&saved); err != nil {
		t.Fatal(err)
	}
	signed := openImage(t, bytes.NewReader(saved.Bytes()))
	cs := signed.CodeSignature()
	if cs == nil || cs.Offset != testPage+8 || len(cs.CodeDirectories) != 1 {
		t.Fatalf("signature = %v", cs)
	}
	want := []byte{0xee, 0, 0, 0, 0, 0, 0, 0}
	if got := saved.Bytes()[testPage : testPage+8]; !bytes.Equal(got, want) {
		t.Errorf("data before the signature = %x", got)
	}
}

func TestFullRead(t *testing.T) {
	for _, tc := range []struct {
		n         int
		err, want error
	}{
		{4, nil, nil}, {4, io.EOF, nil}, {3, io.EOF, io.EOF}, {3, nil, io.EOF},
		{4, io.ErrClosedPipe, io.ErrClosedPipe}, {3, io.ErrClosedPipe, io.ErrClosedPipe},
	} {
		if got := fullRead(tc.n, 4, tc.err); got != tc.want {
			t.Errorf("fullRead(%d, 4, %v) = %v, want %v", tc.n, tc.err, got, tc.want)
		}
	}
}

// The opcode lists of LC_DYLD_INFO are laid out back to back, and the last one
// can end the file.
func TestCreateDyldInfoAtEOF(t *testing.T) {
	data := []byte("..rrbbbwwwwlleeeee")
	info := types.DyldInfoCmd{
		LoadCmd: types.LC_DYLD_INFO_ONLY, RebaseOff: 2, RebaseSize: 2, BindOff: 4, BindSize: 3,
		WeakBindOff: 7, WeakBindSize: 4, LazyBindOff: 11, ExportOff: 13, ExportSize: 5,
	}
	only := &DyldInfoOnly{DyldInfo: DyldInfo{DyldInfoCmd: info}}
	f := &File{FileTOC: FileTOC{Loads: loads{only}}}
	f.cr = types.NewCustomSectionReader(
		exactEOFReader{bytes.NewReader(data)}, &types.VMAddrConverter{}, 0, 1<<62)
	got, load, err := f.createDyldInfo(0x100)
	if err != nil || load != Load(only) || string(got) != "rrbbbwwwweeeee" {
		t.Fatalf("got %q, %v, %v", got, load, err)
	}
	want := info
	want.RebaseOff, want.BindOff, want.WeakBindOff, want.ExportOff = 0x100, 0x102, 0x105, 0x109
	if only.DyldInfoCmd != want {
		t.Errorf("got %+v, want %+v", only.DyldInfoCmd, want)
	}

	only.DyldInfoCmd = info
	only.ExportSize = 1<<32 - 1
	_, _, err = f.createDyldInfo(0x100)
	requireErrorContains(t, err, "export data: 0xffffffff bytes at offset 0xd")
}
