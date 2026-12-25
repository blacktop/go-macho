package fixupchains

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
)

// newTestChains returns unparsed fixups for one segment at offset 0 of a
// two-page image whose pointers are given by offset.
func newTestChains(
	t *testing.T, format DCPtrKind, size uint32, starts []DCPtrStart, pointers map[int]uint64,
) *DyldChainedFixups {
	t.Helper()
	var payload bytes.Buffer
	for _, value := range []any{
		DyldChainedFixupsHeader{StartsOffset: 28}, // no imports
		uint32(1), uint32(8), // one segment, 8 bytes into the starts
		DyldChainedStartsInSegment{
			Size: size, PageSize: 0x1000, PointerFormat: format, PageCount: 2,
		},
		starts,
	} {
		if err := binary.Write(&payload, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	image := make([]byte, 0x2000)
	for offset, pointer := range pointers {
		binary.LittleEndian.PutUint64(image[offset:], pointer)
	}
	var reader types.MachoReader = types.NewCustomSectionReader(
		bytes.NewReader(image), nil, 0, int64(len(image)))
	return NewChainedFixups(bytes.NewReader(payload.Bytes()), &reader, binary.LittleEndian)
}

func parseTestChains(
	t *testing.T, format DCPtrKind, size uint32, starts []DCPtrStart, pointers map[int]uint64,
) (*DyldChainedFixups, error) {
	t.Helper()
	return newTestChains(t, format, size, starts, pointers).Parse()
}

func startsSize(entries int) uint32 { return uint32(22 + 2*entries) }

const multi, last = DYLD_CHAINED_PTR_START_MULTI, DYLD_CHAINED_PTR_START_LAST

func parseMultipleStarts(t *testing.T) *DyldChainedFixups {
	t.Helper()
	starts := []DCPtrStart{0x10, multi | 2, 0x20, 0x40 | last}
	pointers := map[int]uint64{0x10: 0x1, 0x1020: 0x2, 0x1040: 0x3}
	dcf, err := parseTestChains(t, DYLD_CHAINED_PTR_64, startsSize(4), starts, pointers)
	if err != nil {
		t.Fatal(err)
	}
	return dcf
}

func TestMultipleChainStartsPerPage(t *testing.T) {
	dcf := parseMultipleStarts(t)
	want := []uint64{0x10, 0x1020, 0x1040}
	fixups := dcf.Starts[0].Fixups
	if len(fixups) != len(want) {
		t.Fatalf("fixups = %v, want offsets %#x", fixups, want)
	}
	for i, offset := range want {
		if fixups[i].Offset() != offset || fixups[i].Raw() != uint64(i+1) {
			t.Errorf("fixup %d = %#x at %#x, want offset %#x",
				i, fixups[i].Raw(), fixups[i].Offset(), offset)
		}
		fixup, err := dcf.GetFixupAtOffset(offset)
		if err != nil || fixup != fixups[i] {
			t.Errorf("fixup at %#x = %v, %v", offset, fixup, err)
		}
	}
}

func TestGetFixupAtOffsetWithoutChain(t *testing.T) {
	dcf := parseMultipleStarts(t)
	if _, err := dcf.GetFixupAtOffset(0x1030); !errors.Is(err, ErrNoFixupAtOffset) {
		t.Errorf("fixup between chains: err = %v", err)
	}
	if _, err := dcf.GetFixupAtOffset(0x2020); err == nil {
		t.Error("overflow entries were taken for pages")
	}
}

func TestMalformedChainStarts(t *testing.T) {
	none := DYLD_CHAINED_PTR_START_NONE
	for _, tc := range []struct {
		name   string
		size   uint32
		starts []DCPtrStart
		want   string
	}{
		{"index past the array", startsSize(3), []DCPtrStart{multi | 9, none, 0x10 | last},
			"index 9 is outside the 3 page starts"},
		{"no last entry", startsSize(4), []DCPtrStart{multi | 2, none, 0x10, 0x20},
			"index 2 have no last entry in the 4 page starts"},
		{"size past the payload", 1<<32 - 1, []DCPtrStart{multi | 3, none, 0x10 | last},
			"index 3 is outside the 3 page starts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseTestChains(t, DYLD_CHAINED_PTR_64, tc.size, tc.starts, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestSharedChainStarts(t *testing.T) {
	// Both pages list the same three chain starts, at pointers 0, 1 and 2.
	starts := []DCPtrStart{multi | 2, multi | 2, 0, 8, 16 | last}
	_, err := parseTestChains(t, DYLD_CHAINED_PTR_64, startsSize(5), starts, nil)
	if err != nil {
		t.Fatalf("one list for the same offsets in two pages: %v", err)
	}

	const segments, pages = 8, 16
	var payload bytes.Buffer
	for _, value := range []any{
		DyldChainedFixupsHeader{StartsOffset: 28}, uint32(segments), [segments]uint32{
			36, 36, 36, 36, 36, 36, 36, 36,
		},
		DyldChainedStartsInSegment{Size: startsSize(pages), PageSize: 0x1000,
			PointerFormat: DYLD_CHAINED_PTR_64, PageCount: pages},
		make([]DCPtrStart, pages),
	} {
		if err := binary.Write(&payload, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	var image types.MachoReader = types.NewCustomSectionReader(
		bytes.NewReader(make([]byte, 0x2000)), nil, 0, 0x2000)
	dcf := NewChainedFixups(bytes.NewReader(payload.Bytes()), &image, binary.LittleEndian)
	for _, call := range []string{"first", "second"} {
		if _, err := dcf.Parse(); err == nil || !strings.Contains(err.Error(), "-byte payload") {
			t.Fatalf("%s parse of 8 segments that share their starts: err = %v", call, err)
		}
	}
}

// Only the overflow entries of multiple starts extend the array past PageCount.
func TestPageStartsWithoutOverflow(t *testing.T) {
	starts := []DCPtrStart{0x10, DYLD_CHAINED_PTR_START_NONE, 0, 0}
	dcf, err := parseTestChains(t, DYLD_CHAINED_PTR_64, startsSize(4), starts, nil)
	if err != nil || len(dcf.Starts[0].PageStarts) != 2 {
		t.Fatalf("starts = %+v, err = %v, want 2 page starts", dcf, err)
	}
}

// The page starts are read by PageCount even if Size leaves them out.
func TestChainStartsSizeTooSmall(t *testing.T) {
	starts := []DCPtrStart{0x10, 0x20}
	dcf, err := parseTestChains(t, DYLD_CHAINED_PTR_64, 0, starts, nil)
	if err != nil || len(dcf.Starts[0].Fixups) != 2 {
		t.Fatalf("fixups = %+v, err = %v", dcf, err)
	}
}

func TestUserland24ImportOrdinalBounds(t *testing.T) {
	const bind, auth = uint64(1) << 62, uint64(1) << 63
	starts := []DCPtrStart{0x10, DYLD_CHAINED_PTR_START_NONE}
	for name, pointer := range map[string]uint64{"bind": bind | 5, "auth bind": bind | auth | 5} {
		t.Run(name, func(t *testing.T) {
			_, err := parseTestChains(t, DYLD_CHAINED_PTR_ARM64E_USERLAND24, startsSize(2), starts,
				map[int]uint64{0x10: pointer})
			want := "import ordinal 5 of the bind at 0x10 is outside the 0 imports"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want %q", err, want)
			}
		})
	}
}

// The MULTI bit of a page's own entry must not pass for the LAST bit.
func TestMultipleStartsOutsideOverflow(t *testing.T) {
	none := DYLD_CHAINED_PTR_START_NONE
	for _, tc := range []struct {
		name   string
		size   uint32
		starts []DCPtrStart
		want   string
	}{
		{"own entry", 26, []DCPtrStart{multi, none}, "index 0 is inside the entries of the 2"},
		{"size without entries", 22, []DCPtrStart{multi, none}, "index 0 is inside the entries"},
		{"last page", 28, []DCPtrStart{multi | 1, none, last}, "index 1 is inside the entries"},
		{"no overflow", 26, []DCPtrStart{multi | 2, none, last}, "index 2 is outside the 2 page"},
		{"half an overflow entry", 27, []DCPtrStart{multi | 2, none, last}, "index 2 is outside"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chains := func() *DyldChainedFixups {
				return newTestChains(
					t, DYLD_CHAINED_PTR_32, tc.size, tc.starts, map[int]uint64{0: 0x42})
			}
			if _, err := chains().Parse(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Parse: err = %v, want %q", err, tc.want)
			}
			fixup, err := chains().GetFixupAtOffset(0)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("GetFixupAtOffset = %v, err = %v, want %q", fixup, err, tc.want)
			}
		})
	}
}
