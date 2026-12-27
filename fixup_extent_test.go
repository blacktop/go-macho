package macho

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"github.com/blacktop/go-macho/pkg/fixupchains"
	"github.com/blacktop/go-macho/types"
)

const (
	extentSegment = 0x1000         // file offset of the segment of an extentTest
	extentRaw     = 0x123400000056 // a rebase that ends its chain
	noChain       = fixupchains.DYLD_CHAINED_PTR_START_NONE
)

type extentTest struct {
	name          string
	memsz, filesz uint64
	starts        []fixupchains.DCPtrStart
	unmatched     bool   // the starts are of a second segment, which does not exist
	noSegment     bool   // the image has no segment command
	placedAt      uint64 // where the payload itself places the segment
	location      uint64 // file offset of the only fixup
	want          string
}

// file returns an image that has one segment and one chained fixup.
func (tc extentTest) file(t *testing.T, config ...FileConfig) *File {
	t.Helper()
	offsets := []uint32{12, 0}
	if tc.unmatched {
		offsets = []uint32{0, 12}
	}
	var payload bytes.Buffer
	for _, part := range []any{
		fixupchains.DyldChainedFixupsHeader{StartsOffset: 28},
		uint32(len(offsets)), offsets,
		fixupchains.DyldChainedStartsInSegment{
			Size: uint32(22 + 2*len(tc.starts)), PageSize: 0x1000,
			PointerFormat: fixupchains.DYLD_CHAINED_PTR_ARM64E_KERNEL,
			SegmentOffset: tc.placedAt,
			PageCount:     uint16(len(tc.starts)),
		},
		tc.starts,
	} {
		if err := binary.Write(&payload, binary.LittleEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	const payloadOffset = 0x3000
	segment := Segment{SegmentHeader: SegmentHeader{
		LoadCmd: types.LC_SEGMENT_64, Len: uint32(binary.Size(types.Segment64{})), Name: "__DATA",
		Addr: 0x10000, Memsz: tc.memsz, Offset: extentSegment, Filesz: tc.filesz,
	}}
	command := types.LinkEditDataCmd{
		LoadCmd: types.LC_DYLD_CHAINED_FIXUPS, Len: 16,
		Offset: payloadOffset, Size: uint32(payload.Len()),
	}
	header := types.FileHeader{
		Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_EXECUTE,
		NCommands: 2, SizeCommands: segment.Len + command.Len,
	}
	if tc.noSegment {
		header.NCommands, header.SizeCommands = 1, command.Len
	}
	data := make([]byte, payloadOffset, payloadOffset+payload.Len())
	order := binary.LittleEndian
	off := header.Put(data, order)
	if !tc.noSegment {
		off += segment.Put64(data[off:], order)
	}
	var encoded bytes.Buffer
	if err := binary.Write(&encoded, order, command); err != nil {
		t.Fatal(err)
	}
	copy(data[off:], encoded.Bytes())
	order.PutUint64(data[tc.location:], extentRaw)
	f, err := NewFile(bytes.NewReader(append(data, payload.Bytes()...)), config...)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

var extentTests = []extentTest{
	{name: "pointer across pages of the segment", memsz: 0x2000, filesz: 0x2000,
		starts: []fixupchains.DCPtrStart{0xffc, noChain}, location: 0x1ffc},
	{name: "last pointer of a partial page", memsz: 0x1000, filesz: 0x808,
		starts: []fixupchains.DCPtrStart{0x800}, location: 0x1800},
	{name: "end outside the segment", memsz: 0x1000, filesz: 0x1000,
		starts: []fixupchains.DCPtrStart{0xffc}, location: 0x1ffc,
		want: "fixup at 0x1ffc is outside the 0x1000 bytes of data of the segment at 0x1000"},
	{name: "page outside the segment", memsz: 0x1000, filesz: 0x1000,
		starts: []fixupchains.DCPtrStart{noChain, 0}, location: 0x2000,
		want: "8-byte fixup at 0x2000 is outside the 0x1000 bytes"},
	{name: "past the data of a partial page", memsz: 0x1000, filesz: 0x800,
		starts: []fixupchains.DCPtrStart{0x800}, location: 0x1800,
		want: "8-byte fixup at 0x1800 is outside the 0x800 bytes"},
	{name: "end past the data of a partial page", memsz: 0x1000, filesz: 0x804,
		starts: []fixupchains.DCPtrStart{0x800}, location: 0x1800,
		want: "8-byte fixup at 0x1800 is outside the 0x804 bytes"},
	{name: "past the memory of the segment", memsz: 0x800, filesz: 0x1000,
		starts: []fixupchains.DCPtrStart{0x800}, location: 0x1800,
		want: "8-byte fixup at 0x1800 is outside the 0x800 bytes"},
	{name: "segment without data", memsz: 0x1000, filesz: 0,
		starts: []fixupchains.DCPtrStart{0}, location: 0x1000,
		want: "8-byte fixup at 0x1000 is outside the 0x0 bytes"},
}

func TestChainedFixupSegmentExtent(t *testing.T) {
	for _, tc := range extentTests {
		t.Run(tc.name, func(t *testing.T) {
			dcf, err := tc.file(t).DyldChainedFixups()
			if err != nil {
				t.Fatal(err)
			}
			_, rebaseErr := dcf.Rebase(tc.location, 0)
			_, parseErr := dcf.Parse()
			if tc.want != "" {
				requireErrorContains(t, rebaseErr, tc.want)
				requireErrorContains(t, parseErr, tc.want)
				return
			}
			if rebaseErr != nil || parseErr != nil {
				t.Fatalf("Rebase: %v, Parse: %v", rebaseErr, parseErr)
			}
			tc.checkFixup(t, dcf.Starts[0].Fixups)
		})
	}
}

func (tc extentTest) checkFixup(t *testing.T, fixups []fixupchains.Fixup) {
	t.Helper()
	if len(fixups) != 1 || fixups[0].Offset() != tc.location || fixups[0].Raw() != extentRaw {
		t.Errorf("fixups = %v, want one at %#x", fixups, tc.location)
	}
}

// A lookup walks the chain on its own.
func TestGetFixupAtOffsetPastSegment(t *testing.T) {
	tc := extentTest{memsz: 0x1000, filesz: 0x800,
		starts: []fixupchains.DCPtrStart{0x800}, location: 0x1800}
	dcf, err := tc.file(t).DyldChainedFixups()
	if err != nil {
		t.Fatal(err)
	}
	_, err = dcf.GetFixupAtOffset(tc.location)
	requireErrorContains(t, err, "8-byte fixup at 0x1800 is outside the 0x800 bytes")
}

func TestChainStartsWithoutSegment(t *testing.T) {
	tc := extentTest{memsz: 0x1000, filesz: 0x1000, unmatched: true,
		starts: []fixupchains.DCPtrStart{noChain, 0}, location: 0x1000}
	_, err := tc.file(t).DyldChainedFixups()
	requireErrorContains(t, err, "chain starts of segment 1 are outside the 1 segments")

	tc.starts = []fixupchains.DCPtrStart{noChain, noChain}
	dcf, err := tc.file(t).DyldChainedFixups()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dcf.Parse(); err != nil {
		t.Errorf("starts without a chain: %v", err)
	}
}

var withoutSegments = map[string]FileConfig{
	"excluded":     {LoadExcluding: []types.LoadCmd{types.LC_SEGMENT_64}},
	"not included": {LoadIncluding: []types.LoadCmd{types.LC_DYLD_CHAINED_FIXUPS}},
}

// The caller left the segments out, so nothing is wrong with the starts.
func TestChainStartsWithExcludedSegments(t *testing.T) {
	tc := extentTest{memsz: 0x1000, filesz: 0x1000,
		starts: []fixupchains.DCPtrStart{0}, location: 0x1000}
	for name, config := range withoutSegments {
		dcf, err := tc.file(t, config).DyldChainedFixups()
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if len(dcf.Starts) != 2 || len(dcf.Starts[0].PageStarts) != 1 {
			t.Errorf("%s: starts = %+v", name, dcf.Starts)
		}
	}
}

// requireRefused checks that no way to read the fixup of f at location succeeds.
// The lookup may not find a chain there at all, and then its error is another one.
func requireRefused(t *testing.T, f *File, location uint64, want string) {
	t.Helper()
	dcf, err := f.DyldChainedFixups()
	if err != nil {
		requireErrorContains(t, err, want)
		return
	}
	_, err = dcf.Rebase(location, 0)
	requireErrorContains(t, err, want)
	_, err = dcf.Parse()
	requireErrorContains(t, err, want)
	if fixup, err := dcf.GetFixupAtOffset(location); err == nil {
		t.Errorf("GetFixupAtOffset = %v, want an error", fixup)
	}
}

// requireRead checks that every way to read the only fixup of f succeeds.
func (tc extentTest) requireRead(t *testing.T, f *File) {
	t.Helper()
	dcf, err := f.DyldChainedFixups()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dcf.Rebase(tc.location, 0); err != nil {
		t.Error(err)
	}
	if _, err := dcf.Parse(); err != nil {
		t.Fatal(err)
	}
	tc.checkFixup(t, dcf.Starts[0].Fixups)
}

func TestFilteredLoadsWithoutSegment(t *testing.T) {
	tc := extentTest{noSegment: true, placedAt: extentSegment,
		starts: []fixupchains.DCPtrStart{0x800}, location: 0x1800}
	for name, config := range map[string]FileConfig{
		"default":  {},
		"excluded": {LoadExcluding: []types.LoadCmd{types.LC_SEGMENT}},
		"included": {LoadIncluding: []types.LoadCmd{
			types.LC_SEGMENT_64, types.LC_DYLD_CHAINED_FIXUPS,
		}},
		"fixups only": {LoadIncluding: []types.LoadCmd{types.LC_DYLD_CHAINED_FIXUPS}},
	} {
		t.Run(name, func(t *testing.T) {
			requireRefused(t, tc.file(t, config), tc.location,
				"chain starts of segment 0 are outside the 0 segments")
		})
	}
}

// Leaving out the segment commands does not change which fixups are in a segment.
func TestFilteredSegmentExtent(t *testing.T) {
	for name, config := range withoutSegments {
		for _, tc := range extentTests {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				tc.placedAt = extentSegment
				if tc.want != "" {
					requireRefused(t, tc.file(t, config), tc.location, tc.want)
					return
				}
				tc.placedAt = 0x5000 // the segment command decides
				f := tc.file(t, config)
				if len(f.Loads) != 1 || len(f.Segments()) != 0 {
					t.Fatalf("loads = %v", f.Loads)
				}
				tc.requireRead(t, f)
			})
		}
	}
}

// segmentsFile returns an image that has only the given commands.
func segmentsFile(t *testing.T, config FileConfig, commands ...any) *File {
	t.Helper()
	var encoded bytes.Buffer
	for _, command := range commands {
		if err := binary.Write(&encoded, binary.LittleEndian, command); err != nil {
			t.Fatal(err)
		}
	}
	header := types.FileHeader{
		Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_EXECUTE,
		NCommands: uint32(len(commands)), SizeCommands: uint32(encoded.Len()),
	}
	data := make([]byte, types.FileHeaderSize64)
	header.Put(data, binary.LittleEndian)
	f, err := NewFile(bytes.NewReader(append(data, encoded.Bytes()...)), config)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// Fixups refer to segments by index, so an excluded one keeps its position.
func TestExcludedSegmentExtents(t *testing.T) {
	wide := types.Segment64{LoadCmd: types.LC_SEGMENT_64, Len: 72, Offset: 1, Memsz: 2, Filesz: 3}
	narrow := types.Segment32{LoadCmd: types.LC_SEGMENT, Len: 56, Offset: 4, Memsz: 5, Filesz: 6}
	short := [2]uint32{uint32(types.LC_SEGMENT), 8}
	farOffset, farSize := wide, wide
	farOffset.Offset, farSize.Filesz = 1<<63, 1<<63

	type extent [3]uint64
	extents := func(f *File) (all []extent) {
		for _, s := range f.allSegments {
			all = append(all, extent{s.Offset, s.Memsz, s.Filesz})
		}
		return all
	}
	f := segmentsFile(t, FileConfig{LoadExcluding: []types.LoadCmd{types.LC_SEGMENT}},
		narrow, wide, short, narrow)
	want := []extent{{4, 5, 6}, {1, 2, 3}, {}, {4, 5, 6}}
	if got := extents(f); !slices.Equal(got, want) || len(f.Loads) != 1 {
		t.Errorf("LC_SEGMENT excluded: extents = %v, want %v, loads = %v", got, want, f.Loads)
	}
	f = segmentsFile(t, FileConfig{LoadExcluding: []types.LoadCmd{types.LC_SEGMENT_64}},
		farOffset, narrow, farSize)
	want = []extent{{}, {4, 5, 6}, {}}
	if got := extents(f); !slices.Equal(got, want) || len(f.Loads) != 1 {
		t.Errorf("LC_SEGMENT_64 excluded: extents = %v, want %v, loads = %v", got, want, f.Loads)
	}
}
