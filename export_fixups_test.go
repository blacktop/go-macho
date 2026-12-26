package macho

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"slices"
	"testing"

	"github.com/blacktop/go-macho/pkg/fixupchains"
	"github.com/blacktop/go-macho/types"
)

const (
	fixupTestBase = 0x100000 // address of the image
	fixupTestData = 0x1000   // offset of __DATA in the image, and in the file
)

func newFixupTestFile() *File {
	f := &File{FileTOC: FileTOC{
		FileHeader: types.FileHeader{CPU: types.CPUArm64},
		Loads: loads{
			&Segment{SegmentHeader: SegmentHeader{LoadCmd: types.LC_SEGMENT_64,
				Name: "__TEXT", Addr: fixupTestBase, Memsz: fixupTestData, Filesz: fixupTestData}},
			&Segment{SegmentHeader: SegmentHeader{LoadCmd: types.LC_SEGMENT_64,
				Name: "__DATA", Addr: fixupTestBase + fixupTestData, Memsz: 0x5000,
				Offset: fixupTestData, Filesz: 0x5000}},
		},
	}}
	f.vma = &types.VMAddrConverter{VMAddr2Offet: f.getOffset}
	return f
}

func rebasesAt(addresses ...uint64) []fixupchains.Fixup {
	fixups := make([]fixupchains.Fixup, len(addresses))
	for i, address := range addresses {
		fixups[i] = fixupchains.DyldChainedPtrArm64eRebase{Fixup: address, Pointer: address & 0xffff}
	}
	return fixups
}

// exportChains writes the fixups like an export does and returns them unparsed.
func exportChains(
	t *testing.T, f *File, fixups []fixupchains.Fixup,
) *fixupchains.DyldChainedFixups {
	t.Helper()
	pages, err := f.groupFixupsByPage(fixups)
	if err != nil {
		t.Fatal(err)
	}
	starts, err := f.createStartsInSegmentStructure(pages)
	if err != nil {
		t.Fatal(err)
	}
	image, err := f.overwriteFixupEntries(make([]byte, 0x6000), pages, nil)
	if err != nil {
		t.Fatal(err)
	}
	blob := createChainedFixupsStructure(starts, nil, 0, nil, fixupchains.DC_IMPORT)
	var reader types.MachoReader = types.NewCustomSectionReader(
		bytes.NewReader(image), nil, 0, int64(len(image)))
	return fixupchains.NewChainedFixups(bytes.NewReader(blob), &reader, binary.LittleEndian)
}

func requireFixupsAtOffsets(
	t *testing.T, dcf *fixupchains.DyldChainedFixups, fixups []fixupchains.Fixup,
) {
	t.Helper()
	for _, want := range fixups {
		if want.Offset()%8 != 0 {
			continue // GetFixupAtOffset finds only slots aligned to the pointer size
		}
		if got, err := dcf.GetFixupAtOffset(want.Offset()); err != nil || got != want {
			t.Errorf("fixup at %#x = %v, %v, want %v", want.Offset(), got, err, want)
		}
	}
}

func TestExportMultipleChainStartsRoundTrip(t *testing.T) {
	// A delta that is not a multiple of 4 ends a chain. Page 0 has one chain,
	// page 1 none, page 2 three, page 3 one and page 4 two.
	offsets := []uint64{0x1010, 0x1018, 0x3010, 0x3018, 0x3022, 0x3040, 0x3048, 0x4008, 0x5000, 0x500a}
	addresses := make([]uint64, len(offsets))
	for i, offset := range offsets {
		addresses[i] = fixupTestBase + offset
	}
	dcf, err := exportChains(t, newFixupTestFile(), rebasesAt(addresses...)).Parse()
	if err != nil {
		t.Fatal(err)
	}

	fixups := dcf.Starts[1].Fixups
	var gotOffsets, gotTargets []uint64
	for _, fixup := range fixups {
		gotOffsets = append(gotOffsets, fixup.Offset())
		gotTargets = append(gotTargets, fixup.(fixupchains.Rebase).Target())
	}
	if !slices.Equal(gotOffsets, offsets) || !slices.Equal(gotTargets, offsets) {
		t.Fatalf("rebases at %#x to %#x, want %#x for both", gotOffsets, gotTargets, offsets)
	}
	requireFixupsAtOffsets(t, dcf, fixups)
	if _, err := dcf.GetFixupAtOffset(0x2000); !errors.Is(err, fixupchains.ErrNoFixupAtOffset) {
		t.Errorf("fixup in the empty page: err = %v", err)
	}
}

func TestSegmentPageStartsLimits(t *testing.T) {
	const multi, last = 0x8000, 0x8000
	for _, tc := range []struct {
		name  string
		pages int
		want  uint16
		err   string
	}{
		{name: "overflow follows the pages", pages: 3, want: multi | 3},
		{name: "last index", pages: 0x7ffe, want: multi | 0x7ffe},
		// 0x7fff with the multi bit would be DYLD_CHAINED_PTR_START_NONE.
		{name: "index is none", pages: 0x7fff, err: "overflow index 0x7fff exceeds the maximum 0x7ffe"},
		{name: "index past 15 bits", pages: 0x8000,
			err: "overflow index 0x8000 exceeds the maximum 0x7ffe"},
		{name: "page count past 16 bits", pages: 0x10000, err: "65536 pages"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pages := make([][]fixupchains.Fixup, tc.pages)
			pages[0] = rebasesAt(0x1010, 0x1022)
			starts, err := segmentPageStarts(0x1000, pages)
			if tc.err != "" {
				requireErrorContains(t, err, tc.err)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			overflow := starts[tc.pages:]
			if starts[0] != tc.want || len(overflow) != 2 ||
				overflow[0] != 0x10 || overflow[1] != 0x22|last {
				t.Fatalf("page start = %#x, overflow = %#x", starts[0], overflow)
			}
		})
	}
}

// Without multiple starts, a segment can have more pages than the index allows.
func TestSegmentPageStartsManySingleStarts(t *testing.T) {
	pages := make([][]fixupchains.Fixup, 0xffff)
	pages[0xfffe] = rebasesAt(0xfffe*chainedFixupsPageSize + 0x18)
	starts, err := segmentPageStarts(0, pages)
	if err != nil || len(starts) != 0xffff || starts[0xfffe] != 0x18 || starts[0] != 0xffff {
		t.Fatalf("%d page starts, err = %v", len(starts), err)
	}
	_, err = segmentPageStarts(0x1000, [][]fixupchains.Fixup{rebasesAt(0x2000)})
	requireErrorContains(t, err, "not in the page at 0x1000")
}

// chainSparseRebase exports one rebase at offset in a __DATA segment at address
// zero, and returns the bytes that this allocated.
func chainSparseRebase(offset uint64) (uint64, error) {
	f := &File{FileTOC: FileTOC{
		FileHeader: types.FileHeader{CPU: types.CPUArm64},
		Loads: loads{&Segment{SegmentHeader: SegmentHeader{
			LoadCmd: types.LC_SEGMENT_64, Name: "__DATA", Memsz: offset + chainedFixupsPageSize}}},
	}}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, _, _, _, err := f.createChainedFixups(0, nil, nil, map[uint64]uint64{offset: 16}, nil, nil)
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, err
}

func TestCreateChainedFixupsSparseSegment(t *testing.T) {
	const lastPage = 0xfffe // the page count 0xffff is the largest that fits
	if _, err := chainSparseRebase(lastPage * chainedFixupsPageSize); err != nil {
		t.Errorf("last page that fits: %v", err)
	}
	for _, tc := range []struct {
		name   string
		offset uint64
		err    string
	}{
		{name: "past the limit", offset: 0xffff << 12, err: "segment __DATA: 65536 pages"},
		{name: "end of 4 GiB", offset: 1<<32 - 4096, err: "segment __DATA: 1048576 pages"},
		{name: "past 32 bits", offset: 1 << 44, err: "segment __DATA: 4294967297 pages"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allocated, err := chainSparseRebase(tc.offset)
			requireErrorContains(t, err, tc.err)
			// A list of 65,536 pages alone takes 1.5 MiB.
			if allocated > 256<<10 {
				t.Errorf("allocated %d bytes before the error", allocated)
			}
		})
	}
}
