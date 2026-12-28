package fixupchains

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/blacktop/go-macho/types"
)

const testNext = uint64(1) << 51 // one stride to the next 64-bit fixup

// countingReader counts the reads and refuses those that touch failFrom or more.
type countingReader struct {
	data     []byte
	failFrom int64
	reads    int
}

var errUnreadable = errors.New("unreadable")

func (r *countingReader) ReadAt(p []byte, off int64) (int, error) {
	r.reads++
	if off+int64(len(p)) > r.failFrom {
		return 0, errUnreadable
	}
	return bytes.NewReader(r.data).ReadAt(p, off)
}

// pagedChains has a chain in each of pages pages at random strides, with the
// pointers it wrote by offset.
func pagedChains(
	t *testing.T, format DCPtrKind, pages int,
) (*countingReader, []DCPtrStart, []uint64) {
	t.Helper()
	const pageSize = 0x1000
	step, ok := stride(format)
	if !ok {
		t.Fatalf("no stride for %s", format)
	}
	size := pointerSize(format)
	random := rand.New(rand.NewSource(1))
	image := make([]byte, (pages+1)*pageSize)
	starts := make([]DCPtrStart, pages)
	var offsets []uint64
	for page := range starts {
		offset := uint64(random.Intn(8)) * uint64(size)
		starts[page] = DCPtrStart(offset)
		for {
			location := uint64(page*pageSize) + offset
			offsets = append(offsets, location)
			// The last fixup of a page can end in the next one.
			hop := (uint64(size) + step - 1) / step
			hop += uint64(random.Intn(4))
			if offset += hop * step; offset >= pageSize-uint64(size) {
				hop = 0
			}
			if size == 4 {
				raw := uint32(random.Intn(1<<20)) | uint32(hop)<<26
				binary.LittleEndian.PutUint32(image[location:], raw)
			} else {
				raw := uint64(random.Intn(1<<20)) | hop<<51
				binary.LittleEndian.PutUint64(image[location:], raw)
			}
			if hop == 0 {
				break
			}
		}
	}
	return &countingReader{data: image, failFrom: int64(len(image))}, starts, offsets
}

func chainsIn(
	t *testing.T, format DCPtrKind, starts []DCPtrStart, r io.ReaderAt,
) *DyldChainedFixups {
	t.Helper()
	var payload bytes.Buffer
	for _, value := range []any{
		DyldChainedFixupsHeader{StartsOffset: 28}, uint32(1), uint32(8),
		DyldChainedStartsInSegment{Size: startsSize(len(starts)), PageSize: 0x1000,
			PointerFormat: format, PageCount: uint16(len(starts))},
		starts,
	} {
		if err := binary.Write(&payload, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	var reader types.MachoReader = types.NewCustomSectionReader(r, nil, 0, 1<<30)
	return NewChainedFixups(bytes.NewReader(payload.Bytes()), &reader, binary.LittleEndian)
}

func TestWalkReadsEachPageOnce(t *testing.T) {
	for _, format := range []DCPtrKind{
		DYLD_CHAINED_PTR_32, DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET,
		DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_KERNEL,
		DYLD_CHAINED_PTR_64_KERNEL_CACHE, DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE,
	} {
		t.Run(format.String(), func(t *testing.T) {
			const pages = 5
			reader, starts, offsets := pagedChains(t, format, pages)
			dcf, err := chainsIn(t, format, starts, reader).Parse()
			if err != nil {
				t.Fatal(err)
			}
			if reader.reads != pages {
				t.Errorf("%d reads for %d pages", reader.reads, pages)
			}
			fixups := dcf.Starts[0].Fixups
			if len(fixups) != len(offsets) {
				t.Fatalf("%d fixups, want %d", len(fixups), len(offsets))
			}
			for i, offset := range offsets {
				// GetFixupAtOffset reads each pointer on its own.
				want, err := dcf.GetFixupAtOffset(offset)
				if err != nil || fixups[i] != want {
					t.Fatalf("fixup %d = %v, want %v, %v", i, fixups[i], want, err)
				}
			}
		})
	}
}

// A page that cannot be read as a whole still yields the fixups that can.
func TestWalkUnreadablePage(t *testing.T) {
	image := make([]byte, 0x2000)
	binary.LittleEndian.PutUint64(image[0x10:], 0x42|2*testNext)
	starts := []DCPtrStart{0x10}

	reader := &countingReader{data: image, failFrom: 0x20}
	dcf, err := chainsIn(t, DYLD_CHAINED_PTR_64, starts, reader).Parse()
	if err != nil || len(dcf.Starts[0].Fixups) != 2 || dcf.Starts[0].Fixups[0].Raw()&0xff != 0x42 {
		t.Fatalf("fixups = %+v, err = %v", dcf, err)
	}

	reader.failFrom = 0x18
	_, err = chainsIn(t, DYLD_CHAINED_PTR_64, starts, reader).Parse()
	if !errors.Is(err, errUnreadable) || !strings.Contains(err.Error(), "pointer at 0x18") {
		t.Fatalf("err = %v", err)
	}

	short := bytes.NewReader(image[:0x1c])
	_, err = chainsIn(t, DYLD_CHAINED_PTR_64, starts, short).Parse()
	if err == nil || err.Error() != "short read at 0x18" {
		t.Fatalf("err = %v, want a short read at 0x18", err)
	}
}

// The data of a placed segment can end inside its last page.
func TestWalkStopsAtSegmentData(t *testing.T) {
	image := make([]byte, 0x2000)
	binary.LittleEndian.PutUint64(image[0x10:], 0x42|2*testNext)
	for size, want := range map[uint64]string{
		0x20: "",
		0x1c: "8-byte fixup at 0x18 is outside the 0x1c bytes of data of the segment at 0x0",
	} {
		reader := &countingReader{data: image, failFrom: int64(size)}
		dcf := chainsIn(t, DYLD_CHAINED_PTR_64, []DCPtrStart{0x10}, reader)
		if err := dcf.ParseStarts(); err != nil {
			t.Fatal(err)
		}
		dcf.Starts[0].SetSegment(0, size)
		_, err := dcf.Parse()
		if (err == nil) != (want == "") || err != nil && err.Error() != want {
			t.Errorf("%#x bytes: err = %v, want %q", size, err, want)
		}
		if reader.reads != 1 {
			t.Errorf("%#x bytes: %d reads, want 1", size, reader.reads)
		}
	}
}

func TestLookupByOffsetFindsWalkedFixups(t *testing.T) {
	reader, starts, offsets := pagedChains(t, DYLD_CHAINED_PTR_64, 5)
	sorted, err := chainsIn(t, DYLD_CHAINED_PTR_64, starts, reader).Parse()
	if err != nil {
		t.Fatal(err)
	}
	if sorted.Starts[0].unsorted {
		t.Error("ascending chains are marked as unsorted")
	}
	// The second start of page 0 lies in front of the first one.
	unsorted, err := parseTestChains(t, DYLD_CHAINED_PTR_64, startsSize(4),
		[]DCPtrStart{multi | 2, 0x8, 0x80, 0x10 | last}, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireOffsets(t, sorted, offsets)
	requireOffsets(t, unsorted, []uint64{0x10, 0x80, 0x1008})
}

// requireOffsets checks that LookupByOffset finds fixups at the offsets in want
// and at no others.
func requireOffsets(t *testing.T, dcf *DyldChainedFixups, want []uint64) {
	t.Helper()
	var found []uint64
	for offset := uint64(0); offset < 0x6000; offset++ {
		fixup, ok := dcf.LookupByOffset(offset)
		if !ok {
			continue
		}
		if fixup.Offset() != offset {
			t.Fatalf("fixup at %#x = %v", offset, fixup)
		}
		found = append(found, offset)
	}
	if !slices.Equal(found, want) {
		t.Errorf("fixups at %#x, want %#x", found, want)
	}
}

func TestLookupByOffsetSearchesAllSegments(t *testing.T) {
	at := func(offset uint64) Fixup { return DyldChainedPtr64Rebase{Fixup: offset} }
	dcf := &DyldChainedFixups{chainsParsed: true, Starts: []DyldChainedStarts{
		{Fixups: []Fixup{at(0x2000), at(0x2010)}}, {}, {Fixups: []Fixup{at(0x1000), at(0x3000)}},
	}}
	for _, offset := range []uint64{0x1000, 0x2000, 0x2010, 0x3000} {
		if fixup, ok := dcf.LookupByOffset(offset); !ok || fixup.Offset() != offset {
			t.Errorf("fixup at %#x = %v, %t", offset, fixup, ok)
		}
	}
	for _, offset := range []uint64{0, 0x2008, 0x4000} {
		if fixup, ok := dcf.LookupByOffset(offset); ok {
			t.Errorf("fixup at %#x = %v, want none", offset, fixup)
		}
	}
}

func TestLookupByTargetReturnsAllFixups(t *testing.T) {
	const target = 0x1234
	auth := func(diversity uint16) uint64 {
		return NewDyldChainedPtrArm64eAuthRebase(0, target, diversity, 0, 0, 0).Raw()
	}
	// The plain rebase comes last, which used to hide the others.
	starts := []DCPtrStart{multi | 2, 0x10, 0x10, 0x20, 0x30 | last}
	dcf := newTestChains(t, DYLD_CHAINED_PTR_ARM64E, startsSize(5), starts, map[int]uint64{
		0x10: auth(1), 0x20: auth(2), 0x30: 0x9999, 0x1010: target})
	if _, err := dcf.Parse(); err != nil {
		t.Fatal(err)
	}

	var lookups sync.WaitGroup // lookups after Parse may run at the same time
	for i := 0; i < 4; i++ {
		lookups.Add(1)
		go func() {
			defer lookups.Done()
			requireTargets(t, dcf, target, 0x10, 0x20, 0x1010)
		}()
	}
	lookups.Wait()
	dcf.LookupByTarget(target)[0] = nil // the caller's own copy
	requireTargets(t, dcf, target, 0x10, 0x20, 0x1010)

	if got, ok := dcf.GetAuthRebase(target); !ok || got.Diversity() != 2 {
		t.Errorf("auth rebase = %v, %t, want diversity 2", got, ok)
	}
	if got, ok := dcf.GetAuthRebase(0x9999); ok {
		t.Errorf("auth rebase of a plain target = %v", got)
	}
}

// requireTargets checks the offsets of the fixups that point to target.
func requireTargets(t *testing.T, dcf *DyldChainedFixups, target uint64, want ...uint64) {
	t.Helper()
	var offsets []uint64
	for _, fixup := range dcf.LookupByTarget(target) {
		offsets = append(offsets, fixup.Offset())
	}
	if !slices.Equal(offsets, want) {
		t.Errorf("fixups at %#x, want %#x", offsets, want)
	}
}

func TestGetAuthRebaseKernelCache(t *testing.T) {
	const target, isAuth, diversity = 0x100, uint64(1) << 63, uint64(7) << 32
	dcf, err := parseTestChains(t, DYLD_CHAINED_PTR_64_KERNEL_CACHE, startsSize(2),
		[]DCPtrStart{0x10, 0x10}, map[int]uint64{
			0x10: target | diversity | isAuth, 0x1010: target | 2*testNext, 0x1018: 0x200})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := dcf.GetAuthRebase(target); !ok || got.Diversity() != 7 {
		t.Errorf("auth rebase = %v, %t, want diversity 7", got, ok)
	}
	if got, ok := dcf.GetAuthRebase(0x200); ok {
		t.Errorf("a rebase without authentication = %v", got)
	}
}

func TestGetFixupAtOffsetStride(t *testing.T) {
	for _, tc := range []struct {
		format    DCPtrKind
		offset    int
		unstrided uint64
	}{
		{DYLD_CHAINED_PTR_64, 0x14, 0x16},
		{DYLD_CHAINED_PTR_ARM64E_KERNEL, 0x14, 0x15},
		{DYLD_CHAINED_PTR_64_KERNEL_CACHE, 0x14, 0x12},
		{DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE, 0x13, 0x14},
		{DYLD_CHAINED_PTR_32, 0x14, 0x16},
		{DYLD_CHAINED_PTR_ARM64E, 0x18, 0x14},
	} {
		t.Run(tc.format.String(), func(t *testing.T) {
			starts := []DCPtrStart{DCPtrStart(tc.offset), DYLD_CHAINED_PTR_START_NONE}
			pointers := map[int]uint64{tc.offset: 0x42}
			dcf := newTestChains(t, tc.format, startsSize(2), starts, pointers)
			fixup, err := dcf.GetFixupAtOffset(uint64(tc.offset))
			if err != nil || fixup.Offset() != uint64(tc.offset) || fixup.Raw() != 0x42 {
				t.Errorf("fixup at %#x = %v, %v", tc.offset, fixup, err)
			}
			if _, err := dcf.GetFixupAtOffset(tc.unstrided); !errors.Is(err, ErrNoFixupAtOffset) {
				t.Errorf("fixup at %#x: err = %v", tc.unstrided, err)
			}
		})
	}
}

// Only the distance from a chain's start is a multiple of the stride.
func TestGetFixupAtOffsetUnalignedStart(t *testing.T) {
	for _, format := range []DCPtrKind{
		DYLD_CHAINED_PTR_ARM64E_KERNEL, DYLD_CHAINED_PTR_64_KERNEL_CACHE,
	} {
		t.Run(format.String(), func(t *testing.T) {
			starts := []DCPtrStart{multi | 2, 0xa, 0x10, 0x22 | last}
			pointers := map[int]uint64{0x10: 0x1, 0x22: 0x2 | 3*testNext, 0x2e: 0x3,
				0x100a: 0x4 | 2*testNext, 0x1012: 0x5}
			dcf := newTestChains(t, format, startsSize(4), starts, pointers)
			for offset := 0; offset < 0x2000; offset++ {
				requireFixupAt(t, dcf, offset, pointers)
			}
		})
	}
}

// requireFixupAt checks that GetFixupAtOffset finds the raw fixup that want has
// at offset, or none if it has none.
func requireFixupAt(t *testing.T, dcf *DyldChainedFixups, offset int, want map[int]uint64) {
	t.Helper()
	fixup, err := dcf.GetFixupAtOffset(uint64(offset))
	raw, ok := want[offset]
	if !ok {
		if !errors.Is(err, ErrNoFixupAtOffset) {
			t.Errorf("fixup at %#x = %v, %v, want none", offset, fixup, err)
		}
		return
	}
	if err != nil || fixup.Offset() != uint64(offset) || fixup.Raw() != raw {
		t.Errorf("fixup at %#x = %v, %v, want %#x", offset, fixup, err, raw)
	}
}

// failingReader returns the data together with an error that is not io.EOF for
// reads that touch failFrom or more.
type failingReader struct {
	data     []byte
	failFrom int64
}

func (r failingReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := bytes.NewReader(r.data).ReadAt(p, off)
	if off+int64(len(p)) > r.failFrom {
		return n, errUnreadable
	}
	return n, err
}

func TestWalkReportsErrorsThatComeWithData(t *testing.T) {
	image := make([]byte, 0x40)
	binary.LittleEndian.PutUint64(image[0x8:], 0x42)
	for failFrom, want := range map[int64]error{
		0:    errUnreadable,
		0xf:  errUnreadable, // inside the fixup
		0x10: nil,           // after it
	} {
		reader := failingReader{data: image, failFrom: failFrom}
		dcf := chainsIn(t, DYLD_CHAINED_PTR_64, []DCPtrStart{0x8}, reader)
		if _, err := dcf.Parse(); !errors.Is(err, want) {
			t.Errorf("failing from %#x: err = %v, want %v", failFrom, err, want)
			continue
		}
		if want != nil {
			continue
		}
		if fixup, ok := dcf.LookupByOffset(0x8); !ok || fixup.Raw() != 0x42 {
			t.Errorf("failing from %#x: fixup = %v, %t", failFrom, fixup, ok)
		}
	}
}
