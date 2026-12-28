package fixupchains

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/blacktop/go-macho/types"
)

// ErrNoFixupAtOffset is returned when no fixup exists at the specified file offset.
var ErrNoFixupAtOffset = errors.New("no fixup found at offset")

// NewChainedFixups creates a new DyldChainedFixups instance
func NewChainedFixups(lcdat *bytes.Reader, sr *types.MachoReader, bo binary.ByteOrder) *DyldChainedFixups {
	return &DyldChainedFixups{
		r:  lcdat,
		sr: *sr,
		bo: bo,
	}
}

// Parse parses a LC_DYLD_CHAINED_FIXUPS load command
func (dcf *DyldChainedFixups) Parse() (*DyldChainedFixups, error) {
	if err := dcf.ParseStarts(); err != nil {
		return nil, err
	}

	if err := dcf.EnsureImports(); err != nil {
		return nil, fmt.Errorf("failed to parse imports: %v", err)
	}

	if dcf.chainsParsed {
		return dcf, nil
	}

	dcf.walked = walkedFixups{}
	for segIdx := range dcf.Starts {
		dcf.Starts[segIdx].Fixups = dcf.Starts[segIdx].Fixups[:0]
		dcf.Starts[segIdx].unsorted = false
		if err := dcf.walkSegmentChains(segIdx); err != nil {
			return nil, err
		}
	}

	dcf.chainsParsed = true

	return dcf, nil
}

func (dcf *DyldChainedFixups) walkSegmentChains(segIdx int) error {
	start := &dcf.Starts[segIdx]
	if start.PageStarts == nil {
		return nil
	}
	page := fixupPage{start: start}
	for pageIndex := uint16(0); pageIndex < start.PageCount; pageIndex++ {
		chainStarts, err := start.pageChainStarts(int(pageIndex))
		if err != nil {
			return fmt.Errorf("segment %d page %d: %w", segIdx, pageIndex, err)
		}
		for _, chainStart := range chainStarts {
			offsetInPage := chainStart &^ DYLD_CHAINED_PTR_START_LAST
			if err := dcf.walkDcFixupChain(&page, pageIndex, offsetInPage); err != nil {
				return err
			}
		}
	}
	return nil
}

// pageChainStarts returns the entries of PageStarts that hold the page's chain
// starts. Several starts lie past the entries of the pages themselves, and the
// last of them has DYLD_CHAINED_PTR_START_LAST set.
func (s *DyldChainedStarts) pageChainStarts(pageIndex int) ([]DCPtrStart, error) {
	pageStart := s.PageStarts[pageIndex]
	if pageStart == DYLD_CHAINED_PTR_START_NONE {
		return nil, nil
	}
	if !pageStart.isMulti() {
		return s.PageStarts[pageIndex : pageIndex+1], nil
	}
	first := int(pageStart &^ DYLD_CHAINED_PTR_START_MULTI)
	if first < int(s.PageCount) {
		return nil, fmt.Errorf("chain starts index %d is inside the entries of the %d pages",
			first, s.PageCount)
	}
	if first >= len(s.PageStarts) {
		return nil, fmt.Errorf("chain starts index %d is outside the %d page starts",
			first, len(s.PageStarts))
	}
	for i, chainStart := range s.PageStarts[first:] {
		if chainStart&DYLD_CHAINED_PTR_START_LAST != 0 {
			return s.PageStarts[first : first+i+1], nil
		}
	}
	return nil, fmt.Errorf("chain starts at index %d have no last entry in the %d page starts",
		first, len(s.PageStarts))
}

// ParseStarts parses the DyldChainedStartsInSegment(s)
func (dcf *DyldChainedFixups) ParseStarts() error {
	if dcf.metadataParsed {
		return nil
	}

	dcf.r.Seek(0, io.SeekStart) // a failed parse can leave the reader anywhere
	if err := binary.Read(dcf.r, dcf.bo, &dcf.DyldChainedFixupsHeader); err != nil {
		return err
	}
	segInfoOffsets, err := dcf.readSegInfoOffsets()
	if err != nil {
		return err
	}

	dcf.Starts = make([]DyldChainedStarts, len(segInfoOffsets))
	var startsSize int64
	for segIdx, segInfoOffset := range segInfoOffsets {
		start := &dcf.Starts[segIdx]
		if err := dcf.parseSegmentStarts(start, segInfoOffset); err != nil {
			return err
		}
		// Each segment has its own page starts, so together they fit in the payload.
		startsSize += int64(binary.Size(start.PageStarts))
		if startsSize > dcf.r.Size() {
			return fmt.Errorf("page starts of the first %d segments take %d bytes of the "+
				"%d-byte payload", segIdx+1, startsSize, dcf.r.Size())
		}
		if dcf.PointerFormat == 0 {
			dcf.PointerFormat = dcf.Starts[segIdx].PointerFormat
		}
	}

	dcf.metadataParsed = true
	dcf.segmentIndex = nil

	return nil
}

// readSegInfoOffsets reads the dyld_chained_starts_in_image: each segment's
// offset from it to the segment's starts.
func (dcf *DyldChainedFixups) readSegInfoOffsets() ([]uint32, error) {
	if _, err := dcf.r.Seek(int64(dcf.StartsOffset), io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek to starts offset %d: %v", dcf.StartsOffset, err)
	}
	var segCount uint32
	if err := binary.Read(dcf.r, dcf.bo, &segCount); err != nil {
		return nil, err
	}
	if err := dcf.checkTable("segment offsets", segCount, uint32(0)); err != nil {
		return nil, err
	}
	segInfoOffsets := make([]uint32, segCount)
	if err := binary.Read(dcf.r, dcf.bo, &segInfoOffsets); err != nil {
		return nil, err
	}
	return segInfoOffsets, nil
}

// checkTable checks that the rest of the payload can hold count entries.
func (dcf *DyldChainedFixups) checkTable(name string, count uint32, entry any) error {
	size := uint64(count) * uint64(binary.Size(entry))
	if left := uint64(dcf.r.Len()); size > left {
		return fmt.Errorf("%d %s take %d bytes but the payload has %d left",
			count, name, size, left)
	}
	return nil
}

// parseSegmentStarts reads a dyld_chained_starts_in_segment. PageStarts gets
// the page_start[] entry of each page and then, if a page is a
// DYLD_CHAINED_PTR_START_MULTI one, the chain_starts[] entries that such pages
// index in the same array.
func (dcf *DyldChainedFixups) parseSegmentStarts(
	start *DyldChainedStarts, segInfoOffset uint32,
) error {
	if segInfoOffset == 0 { // the segment has no fixups
		return nil
	}
	offset := int64(dcf.StartsOffset) + int64(segInfoOffset)
	if _, err := dcf.r.Seek(offset, io.SeekStart); err != nil {
		return fmt.Errorf("failed to seek to starts offset %d: %v", offset, err)
	}
	if err := binary.Read(dcf.r, dcf.bo, &start.DyldChainedStartsInSegment); err != nil {
		return fmt.Errorf("failed to read the starts at offset %d of the %d-byte payload: %w",
			offset, dcf.r.Size(), err)
	}

	start.PageStarts = make([]DCPtrStart, start.PageCount)
	if err := binary.Read(dcf.r, dcf.bo, &start.PageStarts); err != nil {
		return err
	}
	if !slices.ContainsFunc(start.PageStarts, DCPtrStart.isMulti) {
		return nil
	}
	// Size covers the overflow entries; PageCount does not.
	const entrySize = 2
	size := int(start.Size) - binary.Size(start.DyldChainedStartsInSegment) -
		binary.Size(start.PageStarts)
	overflow := make([]DCPtrStart, max(0, min(size, dcf.r.Len()))/entrySize)
	if err := binary.Read(dcf.r, dcf.bo, &overflow); err != nil {
		return err
	}
	start.PageStarts = append(start.PageStarts, overflow...)
	return nil
}

// isMulti reports whether a page_start[] entry is the index of the page's first
// chain start, rather than its only chain start.
func (s DCPtrStart) isMulti() bool {
	return s != DYLD_CHAINED_PTR_START_NONE && s&DYLD_CHAINED_PTR_START_MULTI != 0
}

// ResetSegmentIndex invalidates the cached segment lookup index so it can be rebuilt.
func (dcf *DyldChainedFixups) ResetSegmentIndex() {
	dcf.segmentIndex = nil
}

func (dcf *DyldChainedFixups) ensureSegmentIndex() {
	if dcf.segmentIndex != nil {
		return
	}
	index := make([]segmentRange, 0, len(dcf.Starts))
	for idx := range dcf.Starts {
		start := &dcf.Starts[idx]
		if start.PageCount == 0 || start.PageSize == 0 || start.PageStarts == nil {
			continue
		}
		segStart := start.SegmentOffset
		segEnd := segStart + uint64(start.PageCount)*uint64(start.PageSize)
		if segEnd <= segStart {
			continue
		}
		index = append(index, segmentRange{start: segStart, end: segEnd, index: idx})
	}
	sort.Slice(index, func(i, j int) bool {
		if index[i].start == index[j].start {
			return index[i].end < index[j].end
		}
		return index[i].start < index[j].start
	})
	dcf.segmentIndex = index
}

func (dcf *DyldChainedFixups) findSegmentForOffset(offset uint64) *DyldChainedStarts {
	dcf.ensureSegmentIndex()
	if len(dcf.segmentIndex) == 0 {
		return nil
	}
	i := sort.Search(len(dcf.segmentIndex), func(i int) bool {
		return dcf.segmentIndex[i].start > offset
	})
	if i == 0 {
		cover := dcf.segmentIndex[0]
		if offset >= cover.start && offset < cover.end {
			return &dcf.Starts[cover.index]
		}
		return nil
	}
	cover := dcf.segmentIndex[i-1]
	if offset >= cover.start && offset < cover.end {
		return &dcf.Starts[cover.index]
	}
	if i < len(dcf.segmentIndex) {
		next := dcf.segmentIndex[i]
		if offset >= next.start && offset < next.end {
			return &dcf.Starts[next.index]
		}
	}
	return nil
}

// EnsureImports lazily parses the imports table for chained fixups.
func (dcf *DyldChainedFixups) EnsureImports() error {
	if dcf.importsParsed {
		return nil
	}
	if dcf.r != nil { // the header has the count and the format of the imports
		if err := dcf.ParseStarts(); err != nil {
			return err
		}
	}
	if dcf.ImportsCount == 0 {
		dcf.Imports = dcf.Imports[:0]
		dcf.importsParsed = true
		return nil
	}
	if err := dcf.parseImports(); err != nil {
		return err
	}
	dcf.importsParsed = true
	return nil
}

// Rebase reads and decodes a chained rebase at offset, using that source slot to select the format.
// The offset uses the file-coordinate system configured in the chained-fixups segment metadata.
// The result is a runtime offset: address-based formats subtract preferredLoadAddress, while
// offset-based formats retain their encoded offset. Add the preferred load address once to obtain
// a preferred VM address. The caller must identify an actual chain slot.
func (dcf *DyldChainedFixups) Rebase(offset uint64, preferredLoadAddress uint64) (uint64, error) {
	start, pageStart, err := dcf.locateStartForOffset(offset)
	if err != nil {
		return 0, err
	}
	if pageStart == DYLD_CHAINED_PTR_START_NONE {
		return 0, fmt.Errorf("offset %#x is not covered by chained rebase fixups", offset)
	}
	dcf.PointerFormat = start.PointerFormat

	raw, err := dcf.readFixup(start, offset)
	if err != nil {
		return 0, err
	}

	return dcf.decodeRebaseTarget(start.PointerFormat, offset, raw, preferredLoadAddress)
}

// RebaseRaw decodes raw chained-pointer bits using offset to select the source slot's format.
// The offset uses the file-coordinate system configured in the chained-fixups segment metadata.
// Like Rebase and IsRebase, it returns a runtime offset rather than a VM address. The caller must
// identify an actual chain slot and must not pass already converted pointer bits.
func (dcf *DyldChainedFixups) RebaseRaw(
	offset uint64, raw uint64, preferredLoadAddress uint64,
) (uint64, error) {
	start, pageStart, err := dcf.locateStartForOffset(offset)
	if err != nil {
		return 0, err
	}
	if pageStart == DYLD_CHAINED_PTR_START_NONE {
		return 0, fmt.Errorf("offset %#x is not covered by chained rebase fixups", offset)
	}
	dcf.PointerFormat = start.PointerFormat

	return dcf.decodeRebaseTarget(start.PointerFormat, offset, raw, preferredLoadAddress)
}

// PointerFormatForOffset reports the chained pointer format that applies to the given file offset.
func (dcf *DyldChainedFixups) PointerFormatForOffset(offset uint64) (DCPtrKind, error) {
	start, pageStart, err := dcf.locateStartForOffset(offset)
	if err != nil {
		return 0, err
	}
	if pageStart == DYLD_CHAINED_PTR_START_NONE {
		return 0, fmt.Errorf("offset %#x is not covered by chained fixups", offset)
	}
	dcf.PointerFormat = start.PointerFormat
	return start.PointerFormat, nil
}

func (dcf *DyldChainedFixups) locateStartForOffset(offset uint64) (*DyldChainedStarts, DCPtrStart, error) {
	if err := dcf.ParseStarts(); err != nil {
		return nil, 0, err
	}

	start := dcf.findSegmentForOffset(offset)
	if start == nil {
		return nil, 0, fmt.Errorf("offset %#x is not covered by chained rebase fixups", offset)
	}

	if start.PageSize == 0 {
		return nil, 0, fmt.Errorf("invalid page size for chained fixups segment covering offset %#x", offset)
	}

	pageSize := uint64(start.PageSize)
	segStart := start.SegmentOffset
	if offset < segStart {
		return nil, 0, fmt.Errorf("offset %#x precedes segment start %#x", offset, segStart)
	}
	pageIndex := (offset - segStart) / pageSize
	if pageIndex >= uint64(len(start.PageStarts)) {
		return nil, 0, fmt.Errorf("offset %#x exceeds page array bounds", offset)
	}

	return start, start.PageStarts[pageIndex], nil
}

func (dcf *DyldChainedFixups) decodeRebaseTarget(
	format DCPtrKind, offset uint64, raw uint64, preferredLoadAddress uint64,
) (uint64, error) {
	switch format {
	case DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_USERLAND, DYLD_CHAINED_PTR_ARM64E_USERLAND24,
		DYLD_CHAINED_PTR_ARM64E_KERNEL, DYLD_CHAINED_PTR_ARM64E_FIRMWARE:
		if DcpArm64eIsBind(raw) {
			return 0, fmt.Errorf("offset %#x encodes a bind pointer, not a rebase", offset)
		}
		if DcpArm64eIsAuth(raw) {
			rebase := DyldChainedPtrArm64eAuthRebase{Pointer: raw, Fixup: offset}
			return rebase.Target(), nil
		}
		rebase := DyldChainedPtrArm64eRebase{Pointer: raw, Fixup: offset}
		target := rebase.UnpackTarget()
		if format == DYLD_CHAINED_PTR_ARM64E || format == DYLD_CHAINED_PTR_ARM64E_FIRMWARE {
			target -= preferredLoadAddress
		}
		return target, nil
	case DYLD_CHAINED_PTR_64:
		if Generic64IsBind(raw) {
			return 0, fmt.Errorf("offset %#x encodes a bind pointer, not a rebase", offset)
		}
		rebase := DyldChainedPtr64Rebase{Pointer: raw, Fixup: offset}
		target := rebase.UnpackedTarget()
		target -= preferredLoadAddress
		return target, nil
	case DYLD_CHAINED_PTR_64_OFFSET:
		if Generic64IsBind(raw) {
			return 0, fmt.Errorf("offset %#x encodes a bind pointer, not a rebase", offset)
		}
		rebase := DyldChainedPtr64RebaseOffset{Pointer: raw, Fixup: offset}
		return rebase.UnpackedTarget(), nil
	case DYLD_CHAINED_PTR_64_KERNEL_CACHE, DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE:
		rebase := DyldChainedPtr64KernelCacheRebase{Pointer: raw, Fixup: offset}
		return rebase.Target(), nil
	case DYLD_CHAINED_PTR_32:
		ptr32 := uint32(raw)
		if Generic32IsBind(ptr32) {
			return 0, fmt.Errorf("offset %#x encodes a bind pointer, not a rebase", offset)
		}
		rebase := DyldChainedPtr32Rebase{Pointer: ptr32, Fixup: offset}
		target := rebase.Target()
		return target - preferredLoadAddress, nil
	case DYLD_CHAINED_PTR_32_CACHE:
		rebase := DyldChainedPtr32CacheRebase{Pointer: uint32(raw), Fixup: offset}
		return rebase.Target(), nil
	case DYLD_CHAINED_PTR_32_FIRMWARE:
		rebase := DyldChainedPtr32FirmwareRebase{Pointer: uint32(raw), Fixup: offset}
		return rebase.Target() - preferredLoadAddress, nil
	default:
		return 0, fmt.Errorf("pointer format %d not supported for rebase lookups", format)
	}
}

// fixupPage is the page whose chains are being walked. Its data is read once.
type fixupPage struct {
	start  *DyldChainedStarts
	loaded bool
	base   uint64 // file offset of the loaded page
	data   []byte // what could be read from base on
	buf    []byte // holds data and is reused by the next page
}

func (dcf *DyldChainedFixups) walkDcFixupChain(
	page *fixupPage, pageIndex uint16, offsetInPage DCPtrStart,
) error {
	start := page.start
	step, ok := stride(start.PointerFormat)
	if !ok {
		return fmt.Errorf("unsupported pointer chain format: %d", start.PointerFormat)
	}

	base, err := start.pageOffset(pageIndex)
	if err != nil {
		return err
	}
	for offset := uint64(offsetInPage); ; {
		if err := start.checkInPage(base, offset); err != nil {
			return err
		}
		raw, err := dcf.readPageFixup(page, base, offset)
		if err != nil {
			return err
		}
		if err := dcf.addFixup(start, raw, base+offset); err != nil {
			return err
		}
		next := chainNext(start.PointerFormat, raw)
		if next == 0 {
			return nil
		}
		offset += next * step
	}
}

// readPageFixup reads the raw fixup at offset in the page that starts at base.
func (dcf *DyldChainedFixups) readPageFixup(page *fixupPage, base, offset uint64) (uint64, error) {
	format := page.start.PointerFormat
	size := uint64(pointerSize(format))
	if err := page.start.checkInSegment(base+offset, size); err != nil {
		return 0, err
	}
	if !page.loaded || page.base != base {
		dcf.loadPage(page, base)
	}
	if end := offset + size; end <= uint64(len(page.data)) {
		return dcf.rawPointer(page.data[offset:end]), nil
	}
	return dcf.readRawPointer(format, base+offset)
}

// loadPage reads the page that starts at base, and the end of a fixup that
// crosses into the next page. It reports no error: a fixup outside the data
// that could be read is read on its own, and that reports why it cannot be. If
// the read fails other than at the end of the file, that is every fixup.
func (dcf *DyldChainedFixups) loadPage(page *fixupPage, base uint64) {
	page.loaded, page.base, page.data = true, base, nil
	if dcf.sr == nil {
		return
	}
	start := page.start
	size := uint64(start.PageSize) + uint64(pointerSize(start.PointerFormat)) - 1
	if page.buf == nil {
		page.buf = make([]byte, size)
	}
	if start.placed {
		size = min(size, start.dataSize-(base-start.SegmentOffset))
	}
	n, err := dcf.sr.ReadAt(page.buf[:size], int64(base))
	if err == nil || err == io.EOF {
		page.data = page.buf[:n]
	}
}

// pageOffset returns where a page of the segment starts.
func (s *DyldChainedStarts) pageOffset(index uint16) (uint64, error) {
	offset := uint64(index) * uint64(s.PageSize)
	if s.SegmentOffset > ^uint64(0)-offset-uint64(s.PageSize) {
		return 0, fmt.Errorf("page %d of the segment at offset %#x is past the largest offset",
			index, s.SegmentOffset)
	}
	return s.SegmentOffset + offset, nil
}

// checkInPage checks that the fixup at offset starts in the page that starts at
// page. It can end in the next one: kernels have 8-byte fixups that are only
// 4-byte aligned, and those of an x86-64 kernel cache need no alignment.
// checkInSegment checks where it ends.
func (s *DyldChainedStarts) checkInPage(page, offset uint64) error {
	if offset >= uint64(s.PageSize) {
		return fmt.Errorf(
			"chain leaves the page at %#x: fixup at page offset %#x but page size %#x",
			page, offset, s.PageSize)
	}
	return nil
}

// checkInSegment checks that all size bytes of the fixup at the file offset
// location are data of the segment.
func (s *DyldChainedStarts) checkInSegment(location, size uint64) error {
	if s.placed && (size > s.dataSize || location-s.SegmentOffset > s.dataSize-size) {
		return fmt.Errorf("%d-byte fixup at %#x is outside the %#x bytes of data "+
			"of the segment at %#x", size, location, s.dataSize, s.SegmentOffset)
	}
	return nil
}

// walkedFixups bounds the fixups that walking the chains can yield.
type walkedFixups struct {
	size uint64 // total size of the pointers walked so far
	end  uint64 // largest offset at which one of them ends
}

// add checks that the pointers walked so far, with the one of size bytes at
// offset, fit in front of the largest offset at which one of them ends. They do
// unless chains share pointers, and then a small payload can list a chain
// thousands of times.
func (w *walkedFixups) add(offset, size uint64) error {
	w.size += size
	w.end = max(w.end, offset+size)
	if w.size > w.end {
		return fmt.Errorf("chains repeat or overlap fixups: up to the one at %#x they take "+
			"%d bytes but end at offset %d", offset, w.size, w.end)
	}
	return nil
}

// addFixup records the fixup that raw encodes.
func (dcf *DyldChainedFixups) addFixup(start *DyldChainedStarts, raw, fixupLocation uint64) error {
	size := uint64(pointerSize(start.PointerFormat))
	if err := dcf.walked.add(fixupLocation, size); err != nil {
		return err
	}
	fixup, err := dcf.decodeFixup(start.PointerFormat, raw, fixupLocation)
	if err != nil {
		return err
	}
	if start.PointerFormat == DYLD_CHAINED_PTR_ARM64E_USERLAND24 {
		if bind, ok := fixup.(Bind); ok && bind.Ordinal() >= uint64(len(dcf.Imports)) {
			return fmt.Errorf("import ordinal %d of the bind at %#x is outside the %d imports",
				bind.Ordinal(), fixupLocation, len(dcf.Imports))
		}
	}
	if n := len(start.Fixups); n > 0 && start.Fixups[n-1].Offset() > fixupLocation {
		start.unsorted = true
	}
	start.Fixups = append(start.Fixups, fixup)
	return nil
}

// chainNext returns the distance to the next fixup in strides, or 0 at the end
// of the chain.
func chainNext(format DCPtrKind, raw uint64) uint64 {
	switch format {
	case DYLD_CHAINED_PTR_32, DYLD_CHAINED_PTR_32_CACHE, DYLD_CHAINED_PTR_32_FIRMWARE:
		return Generic32Next(uint32(raw))
	case DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_64_KERNEL_CACHE,
		DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE:
		return Generic64Next(raw)
	default:
		return DcpArm64eNext(raw)
	}
}

// readFixup reads the raw fixup at the file offset location in start's segment.
func (dcf *DyldChainedFixups) readFixup(start *DyldChainedStarts, location uint64) (uint64, error) {
	size := uint64(pointerSize(start.PointerFormat))
	if err := start.checkInSegment(location, size); err != nil {
		return 0, err
	}
	return dcf.readRawPointer(start.PointerFormat, location)
}

func (dcf *DyldChainedFixups) readRawPointer(format DCPtrKind, offset uint64) (uint64, error) {
	size := pointerSize(format)
	if size != 4 && size != 8 {
		return 0, fmt.Errorf("unsupported pointer size for format %d", format)
	}

	// Check if we have a valid reader
	if dcf.sr == nil {
		return 0, fmt.Errorf("no reader available for reading pointer at %#x", offset)
	}

	var buf [8]byte
	n, err := dcf.sr.ReadAt(buf[:size], int64(offset))
	if err != nil && err != io.EOF {
		return 0, fmt.Errorf("failed to read pointer at %#x: %w", offset, err)
	}
	if n != size {
		return 0, fmt.Errorf("short read at %#x", offset)
	}
	return dcf.rawPointer(buf[:size]), nil
}

// rawPointer decodes a pointer of 4 or 8 bytes.
func (dcf *DyldChainedFixups) rawPointer(data []byte) uint64 {
	if len(data) == 4 {
		return uint64(dcf.bo.Uint32(data))
	}
	return dcf.bo.Uint64(data)
}

func (dcf *DyldChainedFixups) parseImports() error {
	dcf.Imports = dcf.Imports[:0]

	imports, err := dcf.readImportTable()
	if err != nil {
		return err
	}
	pool, err := dcf.readSymbolPool()
	if err != nil {
		return err
	}

	dcf.Imports = slices.Grow(dcf.Imports, len(imports))
	for _, i := range imports {
		offset := i.NameOffset()
		end := -1
		if offset < uint64(len(pool)) {
			end = strings.IndexByte(pool[offset:], 0)
		}
		if end < 0 {
			return fmt.Errorf("failed to read string at: %d: %v",
				uint64(dcf.SymbolsOffset)+offset, io.EOF)
		}
		dcf.Imports = append(dcf.Imports, DcfImport{
			Name:   pool[offset : offset+uint64(end)],
			Import: i,
		})
	}

	return nil
}

func (dcf *DyldChainedFixups) readImportTable() ([]Import, error) {
	if _, err := dcf.r.Seek(int64(dcf.ImportsOffset), io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek to imports offset %d: %v", dcf.ImportsOffset, err)
	}
	switch dcf.ImportsFormat {
	case DC_IMPORT:
		return readImports[DyldChainedImport](dcf)
	case DC_IMPORT_ADDEND:
		return readImports[DyldChainedImportAddend](dcf)
	case DC_IMPORT_ADDEND64:
		return readImports[DyldChainedImportAddend64](dcf)
	default:
		return nil, fmt.Errorf("unknown imports format %d", dcf.ImportsFormat)
	}
}

func readImports[T Import](dcf *DyldChainedFixups) ([]Import, error) {
	var entry T
	if err := dcf.checkTable("imports", dcf.ImportsCount, entry); err != nil {
		return nil, err
	}
	table := make([]T, dcf.ImportsCount)
	if err := binary.Read(dcf.r, dcf.bo, &table); err != nil {
		return nil, err
	}
	imports := make([]Import, len(table))
	for i, entry := range table {
		imports[i] = entry
	}
	return imports, nil
}

// readSymbolPool returns the payload from the symbols offset on. Import names
// are substrings of it.
func (dcf *DyldChainedFixups) readSymbolPool() (string, error) {
	if _, err := dcf.r.Seek(int64(dcf.SymbolsOffset), io.SeekStart); err != nil {
		return "", fmt.Errorf("failed to seek to symbols offset %d: %v", dcf.SymbolsOffset, err)
	}
	var pool strings.Builder
	pool.Grow(dcf.r.Len())
	if _, err := dcf.r.WriteTo(&pool); err != nil {
		return "", fmt.Errorf("failed to read symbols: %v", err)
	}
	return pool.String(), nil
}

// IsRebase decodes raw pointer bits using PointerFormat and reports whether they encode a rebase.
// Its result is a runtime offset: address-based formats subtract preferredLoadAddress, while
// offset-based formats retain their encoded offset. Add the preferred load address once to obtain
// a preferred VM address. This does not establish chain membership; use Rebase or RebaseRaw when
// the source slot is known, particularly when an image uses more than one pointer format.
func (dcf *DyldChainedFixups) IsRebase(addr, preferredLoadAddress uint64) (uint64, bool) {
	var targetRuntimeOffset uint64
	switch dcf.PointerFormat {
	case DYLD_CHAINED_PTR_ARM64E:
		fallthrough
	case DYLD_CHAINED_PTR_ARM64E_USERLAND:
		fallthrough
	case DYLD_CHAINED_PTR_ARM64E_USERLAND24:
		fallthrough
	case DYLD_CHAINED_PTR_ARM64E_KERNEL:
		fallthrough
	case DYLD_CHAINED_PTR_ARM64E_FIRMWARE:
		if DcpArm64eIsBind(addr) {
			return 0, false
		}
		if DcpArm64eIsAuth(addr) {
			return DyldChainedPtrArm64eAuthRebase{Pointer: addr}.Target(), true
		}
		if DcpArm64eIsRebase(addr) {
			targetRuntimeOffset = DyldChainedPtrArm64eRebase{Pointer: addr}.UnpackTarget()
			if dcf.PointerFormat == DYLD_CHAINED_PTR_ARM64E ||
				dcf.PointerFormat == DYLD_CHAINED_PTR_ARM64E_FIRMWARE {
				targetRuntimeOffset -= preferredLoadAddress
			}
			return targetRuntimeOffset, true
		}
		return 0, false
	case DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET:
		if Generic64IsBind(addr) {
			return targetRuntimeOffset, false
		}
		targetRuntimeOffset = DyldChainedPtr64Rebase{Pointer: addr}.UnpackedTarget()
		if dcf.PointerFormat == DYLD_CHAINED_PTR_64 {
			targetRuntimeOffset -= preferredLoadAddress
		}
		return targetRuntimeOffset, true
	case DYLD_CHAINED_PTR_64_KERNEL_CACHE, DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE:
		targetRuntimeOffset = DyldChainedPtr64KernelCacheRebase{Pointer: addr}.Target()
		return targetRuntimeOffset, true
	case DYLD_CHAINED_PTR_32:
		if Generic32IsBind(uint32(addr)) {
			return targetRuntimeOffset, false
		}
		targetRuntimeOffset = DyldChainedPtr32Rebase{Pointer: uint32(addr)}.Target()
		targetRuntimeOffset -= preferredLoadAddress
		return targetRuntimeOffset, true
	case DYLD_CHAINED_PTR_32_FIRMWARE:
		targetRuntimeOffset = DyldChainedPtr32FirmwareRebase{Pointer: uint32(addr)}.Target()
		targetRuntimeOffset -= preferredLoadAddress
		return targetRuntimeOffset, true
	default:
		return 0, false
	}
}

// IsBind decodes raw pointer bits using PointerFormat and reports whether they
// encode a bind. It returns the import and the addend to its address: the sum of
// the addends in the pointer and in the import table.
func (dcf *DyldChainedFixups) IsBind(addr uint64) (*DcfImport, int64, bool) {
	if err := dcf.EnsureImports(); err != nil {
		return nil, 0, false
	}
	ordinal, addend, ok := decodeBind(dcf.PointerFormat, addr)
	if !ok || ordinal >= uint64(len(dcf.Imports)) {
		return nil, 0, false
	}
	imp := &dcf.Imports[ordinal]
	return imp, addend + int64(imp.Addend()), true
}

// decodeBind returns the import ordinal and the addend in the raw pointer, if it
// is a bind.
func decodeBind(format DCPtrKind, raw uint64) (ordinal uint64, addend int64, ok bool) {
	switch format {
	case DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_USERLAND,
		DYLD_CHAINED_PTR_ARM64E_USERLAND24, DYLD_CHAINED_PTR_ARM64E_KERNEL,
		DYLD_CHAINED_PTR_ARM64E_FIRMWARE:
		return decodeBindArm64e(format, raw)
	case DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET:
		bind := DyldChainedPtr64Bind{Pointer: raw}
		return bind.Ordinal(), int64(bind.Addend()), bind.IsBind()
	case DYLD_CHAINED_PTR_32:
		bind := DyldChainedPtr32Bind{Pointer: uint32(raw)}
		return bind.Ordinal(), int64(bind.Addend()), bind.IsBind()
	default:
		return 0, 0, false
	}
}

func decodeBindArm64e(format DCPtrKind, raw uint64) (ordinal uint64, addend int64, ok bool) {
	bind := DyldChainedPtrArm64eBind{Pointer: raw}
	ordinal = bind.Ordinal()
	if format == DYLD_CHAINED_PTR_ARM64E_USERLAND24 {
		ordinal = DyldChainedPtrArm64eBind24{Pointer: raw}.Ordinal()
	}
	if !DcpArm64eIsAuth(raw) { // an authenticated bind has its diversity there
		addend = bind.SignExtendedAddend()
	}
	return ordinal, addend, bind.IsBind()
}

// LookupByTarget returns all fixups that point to the given target address, in
// the order in which the chains list them.
// This only includes rebases (including auth rebases), not binds.
// Note: This requires the chains to be walked first (calls Parse if needed).
func (dcf *DyldChainedFixups) LookupByTarget(targetOffset uint64) []Fixup {
	return slices.Clone(dcf.fixupsTo(targetOffset))
}

// fixupsTo returns the rebases to target. The first call indexes all rebases.
func (dcf *DyldChainedFixups) fixupsTo(target uint64) []Fixup {
	if !dcf.chainsParsed {
		if _, err := dcf.Parse(); err != nil {
			return nil
		}
	}
	dcf.indexTargets.Do(func() {
		dcf.targets = make(map[uint64][]Fixup)
		for i := range dcf.Starts {
			for _, fixup := range dcf.Starts[i].Fixups {
				if rebase, ok := fixup.(Rebase); ok {
					to := rebase.Target()
					dcf.targets[to] = append(dcf.targets[to], fixup)
				}
			}
		}
	})
	return dcf.targets[target]
}

// LookupByOffset returns the fixup at the given file offset (where the fixup is located).
// Note: This requires the chains to be walked first (calls Parse if needed).
func (dcf *DyldChainedFixups) LookupByOffset(fileOffset uint64) (Fixup, bool) {
	// Ensure chains have been walked to populate the Fixups slices
	if !dcf.chainsParsed {
		if _, err := dcf.Parse(); err != nil {
			return nil, false
		}
	}

	for i := range dcf.Starts {
		if fixup, ok := dcf.Starts[i].fixupAt(fileOffset); ok {
			return fixup, true
		}
	}
	return nil, false
}

// fixupAt returns the segment's fixup at the file offset.
func (s *DyldChainedStarts) fixupAt(offset uint64) (Fixup, bool) {
	var i int
	if s.unsorted {
		i = slices.IndexFunc(s.Fixups, func(f Fixup) bool { return f.Offset() == offset })
	} else {
		i = sort.Search(len(s.Fixups), func(i int) bool { return s.Fixups[i].Offset() >= offset })
	}
	if i < 0 || i == len(s.Fixups) || s.Fixups[i].Offset() != offset {
		return nil, false
	}
	return s.Fixups[i], true
}

// GetAuthRebase returns the auth rebase at the given target, if it exists. If
// there are several, it returns the last one; LookupByTarget returns all.
// This is useful for quickly checking if a pointer is authenticated and getting its diversity.
// Note: This requires the chains to be walked first (calls Parse if needed).
func (dcf *DyldChainedFixups) GetAuthRebase(targetOffset uint64) (Auth, bool) {
	fixups := dcf.fixupsTo(targetOffset)
	for i := len(fixups) - 1; i >= 0; i-- {
		if auth, ok := asAuth(fixups[i]); ok {
			return auth, true
		}
	}
	return nil, false
}

// asAuth returns fixup as an Auth if it is authenticated. Kernel cache rebases
// have one type whether they are or not.
func asAuth(fixup Fixup) (Auth, bool) {
	if rebase, ok := fixup.(DyldChainedPtr64KernelCacheRebase); ok && rebase.IsAuth() == 0 {
		return nil, false
	}
	auth, ok := fixup.(Auth)
	return auth, ok
}

func (dcf *DyldChainedFixups) GetFixupAtOffset(offset uint64) (Fixup, error) {
	// Ensure metadata is parsed
	if err := dcf.ParseStarts(); err != nil {
		return nil, fmt.Errorf("failed to parse starts: %w", err)
	}

	// Ensure imports are available for bind fixups
	if err := dcf.EnsureImports(); err != nil {
		return nil, fmt.Errorf("failed to ensure imports: %w", err)
	}

	// Find the segment and page start for this offset
	start, pageStart, err := dcf.locateStartForOffset(offset)
	if err != nil {
		return nil, fmt.Errorf("failed to locate start for offset %#x: %w", offset, err)
	}

	// If page has no fixups, this offset can't contain a fixup
	if pageStart == DYLD_CHAINED_PTR_START_NONE {
		return nil, ErrNoFixupAtOffset
	}

	return dcf.findFixup(start, offset)
}

// findFixup returns the fixup at offset, which must lie in start's segment, or
// ErrNoFixupAtOffset if no chain on its page reaches it.
func (dcf *DyldChainedFixups) findFixup(start *DyldChainedStarts, offset uint64) (Fixup, error) {
	// Calculate page boundaries
	pageSize := uint64(start.PageSize)
	segStart := start.SegmentOffset
	pageIndex := (offset - segStart) / pageSize
	pageContentStart := segStart + pageIndex*pageSize
	offsetInPage := offset - pageContentStart

	strideVal, ok := stride(start.PointerFormat)
	if !ok {
		return nil, fmt.Errorf("unsupported pointer chain format: %d", start.PointerFormat)
	}

	chainStarts, err := start.pageChainStarts(int(pageIndex))
	if err != nil {
		return nil, fmt.Errorf("segment page %d: %w", pageIndex, err)
	}
	for _, chainStart := range chainStarts {
		chainOffset := uint64(chainStart &^ DYLD_CHAINED_PTR_START_LAST)
		// A chain goes forward in strides from its start, which need not be aligned.
		if offsetInPage < chainOffset || (offsetInPage-chainOffset)%strideVal != 0 {
			continue
		}
		found, fixup, err := dcf.checkChainForOffset(
			start, pageContentStart, chainOffset, offsetInPage)
		if err != nil {
			return nil, err
		}
		if found {
			return fixup, nil
		}
	}

	return nil, ErrNoFixupAtOffset
}

// checkChainForOffset walks a single chain to see if it contains the target offset.
// Returns (true, fixup, nil) if found, (false, nil, nil) if not found, or (false, nil, err) on error.
func (dcf *DyldChainedFixups) checkChainForOffset(start *DyldChainedStarts, pageContentStart, chainStartOffset, targetOffsetInPage uint64) (bool, Fixup, error) {
	currentOffset := chainStartOffset
	strideVal, ok := stride(start.PointerFormat)
	if !ok {
		return false, nil, fmt.Errorf("unsupported pointer chain format: %d", start.PointerFormat)
	}

	for {
		fixupLocation := pageContentStart + currentOffset
		raw, err := dcf.readFixup(start, fixupLocation)
		if err != nil {
			return false, nil, err
		}
		if currentOffset == targetOffsetInPage {
			fixup, err := dcf.decodeFixup(start.PointerFormat, raw, fixupLocation)
			return true, fixup, err
		}

		next := chainNext(start.PointerFormat, raw)

		// If next is 0, we've reached the end of the chain
		if next == 0 {
			break
		}

		// Move to next fixup in chain
		currentOffset += next * strideVal

		// Safety check to prevent infinite loops
		if currentOffset > uint64(start.PageSize) {
			break
		}
	}

	return false, nil, nil
}

// decodeFixup decodes raw into the Fixup type for its pointer format. A bind
// whose ordinal is outside the imports has no import name.
func (dcf *DyldChainedFixups) decodeFixup(
	format DCPtrKind, raw, fixupLocation uint64,
) (Fixup, error) {
	switch format {
	case DYLD_CHAINED_PTR_32:
		if Generic32IsBind(uint32(raw)) {
			bind := DyldChainedPtr32Bind{Pointer: uint32(raw), Fixup: fixupLocation}
			bind.Import = dcf.importName(bind.Ordinal())
			return bind, nil
		}
		return DyldChainedPtr32Rebase{Pointer: uint32(raw), Fixup: fixupLocation}, nil
	case DYLD_CHAINED_PTR_32_CACHE:
		return DyldChainedPtr32CacheRebase{Pointer: uint32(raw), Fixup: fixupLocation}, nil
	case DYLD_CHAINED_PTR_32_FIRMWARE:
		return DyldChainedPtr32FirmwareRebase{Pointer: uint32(raw), Fixup: fixupLocation}, nil
	case DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET:
		return dcf.decodeFixup64(format, raw, fixupLocation), nil
	case DYLD_CHAINED_PTR_64_KERNEL_CACHE, DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE:
		return DyldChainedPtr64KernelCacheRebase{Pointer: raw, Fixup: fixupLocation}, nil
	case DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_USERLAND,
		DYLD_CHAINED_PTR_ARM64E_USERLAND24, DYLD_CHAINED_PTR_ARM64E_KERNEL,
		DYLD_CHAINED_PTR_ARM64E_FIRMWARE:
		return dcf.decodeFixupArm64e(format, raw, fixupLocation), nil
	default:
		return nil, fmt.Errorf("unsupported pointer format %d for fixup decoding", format)
	}
}

func (dcf *DyldChainedFixups) decodeFixup64(format DCPtrKind, raw, fixupLocation uint64) Fixup {
	// NOTE: fixup-chains.h seems to indicate that DYLD_CHAINED_PTR_64_OFFSET is a
	// rebase, but it can also be a bind
	if Generic64IsBind(raw) {
		bind := DyldChainedPtr64Bind{Pointer: raw, Fixup: fixupLocation}
		bind.Import = dcf.importName(bind.Ordinal())
		return bind
	}
	if format == DYLD_CHAINED_PTR_64_OFFSET { // target is vm offset
		return DyldChainedPtr64RebaseOffset{Pointer: raw, Fixup: fixupLocation}
	}
	return DyldChainedPtr64Rebase{Pointer: raw, Fixup: fixupLocation} // target is vmaddr
}

func (dcf *DyldChainedFixups) decodeFixupArm64e(format DCPtrKind, raw, fixupLocation uint64) Fixup {
	auth := DcpArm64eIsAuth(raw)
	if !DcpArm64eIsBind(raw) {
		if auth {
			return DyldChainedPtrArm64eAuthRebase{Pointer: raw, Fixup: fixupLocation}
		}
		return DyldChainedPtrArm64eRebase{Pointer: raw, Fixup: fixupLocation}
	}
	bind24 := format == DYLD_CHAINED_PTR_ARM64E_USERLAND24
	switch {
	case bind24 && auth:
		bind := DyldChainedPtrArm64eAuthBind24{Pointer: raw, Fixup: fixupLocation}
		bind.Import = dcf.importName(bind.Ordinal())
		return bind
	case bind24:
		bind := DyldChainedPtrArm64eBind24{Pointer: raw, Fixup: fixupLocation}
		bind.Import = dcf.importName(bind.Ordinal())
		return bind
	case auth:
		bind := DyldChainedPtrArm64eAuthBind{Pointer: raw, Fixup: fixupLocation}
		bind.Import = dcf.importName(bind.Ordinal())
		return bind
	default:
		bind := DyldChainedPtrArm64eBind{Pointer: raw, Fixup: fixupLocation}
		bind.Import = dcf.importName(bind.Ordinal())
		return bind
	}
}

func (dcf *DyldChainedFixups) importName(ordinal uint64) string {
	if ordinal >= uint64(len(dcf.Imports)) {
		return ""
	}
	return dcf.Imports[ordinal].Name
}
