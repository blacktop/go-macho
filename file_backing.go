package macho

import (
	"fmt"
	"io"
	"slices"

	"github.com/blacktop/go-macho/types"
)

// isUnmapped reports whether the segment has data in the file but takes up no
// memory, like the __DWARF of a Go binary. The address of such a segment and of
// its sections is that of other data, or of none: only file offsets locate them.
func (s *Segment) isUnmapped() bool { return s.Memsz == 0 && s.Filesz > 0 }

// sectionReader returns a reader of the data of sec, a section of s. In an
// unmapped segment, a section whose data is not in the segment has none to read.
func (s *Segment) sectionReader(r types.MachoReader, sec *types.Section) *io.SectionReader {
	offset, size := uint64(sec.Offset), int64(sec.Size)
	if s.isUnmapped() && sec.Size > 0 {
		if offset >= s.Offset && offset-s.Offset <= s.Filesz &&
			sec.Size <= s.Filesz-(offset-s.Offset) {
			return io.NewSectionReader(r, int64(offset), size)
		}
		if !isZeroFill(sec) {
			return io.NewSectionReader(unreadable{fmt.Errorf(
				"section %s.%s: %#x bytes at offset %#x are outside the data of segment %s",
				sec.Seg, sec.Name, sec.Size, offset, s.Name)}, 0, size)
		}
	}
	return io.NewSectionReader(&addrReaderAt{r, sec.Addr}, 0, size)
}

// unreadable is an io.ReaderAt for data that is known not to exist.
type unreadable struct{ err error }

func (u unreadable) ReadAt([]byte, int64) (int, error) { return 0, u.err }

func (f *File) segmentForFileAddress(address uint64) *Segment {
	for _, load := range f.Loads {
		seg, ok := load.(*Segment)
		if ok && address >= seg.Addr && address-seg.Addr < seg.Memsz {
			return seg
		}
	}
	return nil
}

// sectionForFileAddress returns the section that has address in memory.
func (f *File) sectionForFileAddress(address uint64) *types.Section {
	for _, sec := range f.Sections {
		if address >= sec.Addr && address-sec.Addr < sec.Size && !f.inUnmappedSegment(sec) {
			return sec
		}
	}
	return nil
}

// sectionsIn returns the part of f.Sections that seg contains, whatever segment
// the headers of the sections name.
func (f *File) sectionsIn(seg *Segment) []*types.Section {
	count := uint64(len(f.Sections))
	first := min(uint64(seg.Firstsect), count)
	return f.Sections[first:min(first+uint64(seg.Nsect), count)]
}

// segmentWithSection returns the segment whose load command contains sec, whatever
// segment the header of sec names.
func (f *File) segmentWithSection(sec *types.Section) *Segment {
	for _, seg := range f.Segments() {
		if slices.Contains(f.sectionsIn(seg), sec) {
			return seg
		}
	}
	return nil
}

func (f *File) inUnmappedSegment(sec *types.Section) bool {
	for _, load := range f.Loads {
		seg, ok := load.(*Segment)
		if ok && seg.isUnmapped() && slices.Contains(f.sectionsIn(seg), sec) {
			return true
		}
	}
	return false
}

func (f *File) getOffset(address uint64) (uint64, error) {
	seg := f.segmentForFileAddress(address)
	if seg == nil {
		return 0, fmt.Errorf("address %#x not within any segment's adress range", address)
	}
	delta := address - seg.Addr
	if delta > ^uint64(0)-seg.Offset {
		return 0, fmt.Errorf("file offset for address %#x overflows", address)
	}
	return seg.Offset + delta, nil
}

// fileDataSize bounds an address range for the active reader. Standalone files
// are limited to contiguous file backing; caller-supplied address maps own backing.
// The underlying reader can still report a truncated file.
func (f *File) fileDataSize(addr, max uint64) uint64 {
	if max == 0 {
		return 0
	}
	if max-1 > ^uint64(0)-addr {
		max = ^uint64(0) - addr + 1
	}
	if f.customAddressReader {
		return max
	}
	return f.standaloneFileDataSize(addr, max)
}

func (f *File) standaloneFileDataSize(addr, max uint64) uint64 {
	seg := f.segmentForFileAddress(addr)
	if seg == nil {
		return 0
	}
	size := segmentFileDataSize(seg, addr, max)
	if size == 0 {
		return 0
	}
	// The live global slice preserves cross-segment overlaps and caller mutations.
	for _, sec := range f.Sections {
		if !zeroFillOverlaps(sec, addr, size) {
			continue
		}
		if addr >= sec.Addr {
			return 0
		}
		size = sec.Addr - addr
	}
	return size
}

// segmentFileDataSize requires a nonzero max and an address contained by seg.
func segmentFileDataSize(seg *Segment, addr, max uint64) uint64 {
	delta := addr - seg.Addr
	if delta >= seg.Filesz || delta > ^uint64(0)-seg.Offset {
		return 0
	}
	offset := seg.Offset + delta
	const readerLimit = uint64(1<<63 - 1)
	if offset >= readerLimit {
		return 0
	}
	size := max
	for _, limit := range []uint64{seg.Memsz - delta, seg.Filesz - delta, readerLimit - offset} {
		if limit < size {
			size = limit
		}
	}
	return size
}

func zeroFillOverlaps(sec *types.Section, addr, size uint64) bool {
	if sec.Size == 0 {
		return false
	}
	if sec.Addr <= addr {
		if addr-sec.Addr >= sec.Size {
			return false
		}
	} else if sec.Addr-addr >= size {
		return false
	}
	return isZeroFill(sec)
}

func isZeroFill(sec *types.Section) bool {
	return sec.Flags.IsZerofill() || sec.Flags.IsGbZerofill() ||
		sec.Flags.IsThreadLocalZerofill()
}

func (f *File) hasFileData(addr, size uint64) bool {
	return size != 0 && f.fileDataSize(addr, size) == size
}

func (f *File) hasZeroFillData(addr, size uint64) bool {
	if size == 0 || size-1 > ^uint64(0)-addr {
		return false
	}
	seg := f.segmentForFileAddress(addr)
	if seg == nil {
		return false
	}
	delta := addr - seg.Addr
	if size > seg.Memsz-delta {
		return false
	}
	if delta >= seg.Filesz {
		return true
	}
	for _, sec := range f.Sections {
		if zeroFillContains(sec, addr, size) {
			return true
		}
	}
	return false
}

func zeroFillContains(sec *types.Section, addr, size uint64) bool {
	return zeroFillOverlaps(sec, addr, size) && addr >= sec.Addr &&
		size <= sec.Size-(addr-sec.Addr)
}

func (f *File) checkFileData(addr, size uint64) error {
	if size == 0 {
		return nil
	}
	if addr > ^uint64(0)-(size-1) {
		return fmt.Errorf("file data range at address %#x with size %#x overflows", addr, size)
	}
	if !f.hasFileData(addr, size) {
		return fmt.Errorf("no file data at address %#x with size %#x", addr, size)
	}
	return nil
}
