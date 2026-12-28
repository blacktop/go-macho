package macho

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/blacktop/go-macho/pkg/codesign"
	ctypes "github.com/blacktop/go-macho/pkg/codesign/types"
	"github.com/blacktop/go-macho/pkg/fixupchains"
	"github.com/blacktop/go-macho/pkg/trie"
	"github.com/blacktop/go-macho/types"
)

type segInfo struct {
	Start     uint64
	End       uint64
	VirtStart uint64
	VirtEnd   uint64
}

func (i segInfo) Size(virt bool) uint64 {
	if virt {
		return i.VirtEnd - i.VirtStart
	} else {
		return i.End - i.Start
	}
}

type segMapInfo struct {
	Name       string
	Old        segInfo
	New        segInfo
	OrigMemsz  uint64
	OrigFilesz uint64
	data       []byte // what exists of a cache __LINKEDIT (see fitCacheLinkedit)
}

func (i segMapInfo) LessThan(o segMapInfo) bool {
	return i.Old.Start < o.Old.Start
}

// unmapped reports whether the source segment has data but takes up no memory.
func (i segMapInfo) unmapped() bool { return i.OrigMemsz == 0 && i.OrigFilesz > 0 }

func (i *segMapInfo) Move(offset uint64) {
	i.New.Start += offset
	i.New.End += offset
	if i.unmapped() {
		return
	}
	i.New.VirtStart += offset
	i.New.VirtEnd += offset
}

func (i *segMapInfo) Grow(increase uint64) {
	i.New.End += increase
	i.New.VirtEnd += increase
}

type exportSegMap []segMapInfo

func (m exportSegMap) Len() int {
	return len(m)
}

func (m exportSegMap) Less(i, j int) bool {
	return m[i].LessThan(m[j])
}

func (m exportSegMap) Swap(i, j int) {
	m[i], m[j] = m[j], m[i]
}

// RefreshLayout moves segments until there is no overlap.
func (m exportSegMap) RefreshLayout() {
	var lastOffset uint64 = 0
	for idx := range m {
		segInfo := &m[idx]
		if segInfo.New.Start < lastOffset {
			segInfo.Move(lastOffset - segInfo.New.Start)
		}
		lastOffset = segInfo.New.End
	}
}

// RemapOffset maps a file offset of the source image into the exported image.
// A segment containing the offset wins over one that merely ends at it: cache
// images pack segments back to back, so a segment's end offset is frequently
// the start of an unrelated segment.
func (m exportSegMap) RemapOffset(offset uint64) (uint64, error) {
	for _, segInfo := range m {
		if segInfo.Old.Start <= offset && offset < segInfo.Old.End {
			return segInfo.New.Start + (offset - segInfo.Old.Start), nil
		}
	}
	for _, segInfo := range m {
		if segInfo.Old.Start <= offset && offset <= segInfo.Old.End {
			return segInfo.New.Start + (offset - segInfo.Old.Start), nil
		}
	}
	return 0, fmt.Errorf("failed to remap offset %#x", offset)
}

// RemapAddress maps a VM address of the source image into the exported image.
// As with offsets, a containing segment wins over one that ends at the address
// (which only identifies one-past-the-end references).
// RemapLinkeditOffset remaps the file offset of LINKEDIT data. The segments
// of a shared cache image live in different subcache files, so their file
// offset ranges can overlap; LINKEDIT data must be resolved in __LINKEDIT.
func (m exportSegMap) RemapLinkeditOffset(offset uint64) (uint64, error) {
	if linkedit, ok := m.Lookup("__LINKEDIT"); ok && linkedit.Old.Start <= offset && offset <= linkedit.Old.End {
		return linkedit.New.Start + (offset - linkedit.Old.Start), nil
	}
	return m.RemapOffset(offset)
}

func (m exportSegMap) RemapAddress(address uint64) (uint64, error) {
	for _, segInfo := range m {
		if segInfo.Old.VirtStart <= address && address < segInfo.Old.VirtEnd {
			return segInfo.New.VirtStart + (address - segInfo.Old.VirtStart), nil
		}
	}
	for _, segInfo := range m {
		if segInfo.unmapped() { // Its address is that of other data, or of none.
			continue
		}
		if segInfo.Old.VirtStart <= address && address <= segInfo.Old.VirtEnd {
			return segInfo.New.VirtStart + (address - segInfo.Old.VirtStart), nil
		}
	}
	return 0, fmt.Errorf("failed to remap address %#x", address)
}

func (m exportSegMap) RemapSeg(name string, offset uint64) (uint64, uint64, error) {
	for _, segInfo := range m {
		if segInfo.Name == name {
			return segInfo.New.Start + (offset - segInfo.Old.Start), (segInfo.New.End - segInfo.New.Start), nil
		}
	}
	return 0, 0, fmt.Errorf("failed to remap offset %#x", offset)
}

func (m exportSegMap) Lookup(name string) (segMapInfo, bool) {
	for _, info := range m {
		if info.Name == name {
			return info, true
		}
	}
	return segMapInfo{}, false
}

// dataEnd returns the file offset at which the last segment with data ends. An
// empty segment's file offset is not checked against the file, so it does not count.
// The sum of the sizes can overflow even if every one of them is valid.
func (m exportSegMap) dataEnd() (int, error) {
	var end uint64
	for _, info := range m {
		if info.OrigFilesz == 0 {
			continue
		}
		if info.New.Start < end || info.New.End < info.New.Start || info.New.End > math.MaxInt {
			return 0, fmt.Errorf(
				"segment %s cannot be at file offsets %#x-%#x after data up to %#x",
				info.Name, info.New.Start, info.New.End, end)
		}
		end = info.New.End
	}
	return int(end), nil
}

// shrinkData reduces the data of segment i to its first size bytes and closes
// the gap that this leaves in the file.
func (m exportSegMap) shrinkData(i int, size, pageSize uint64) {
	gap := pageAlign(m[i].OrigFilesz, pageSize) - pageAlign(size, pageSize)
	m[i].OrigFilesz = size
	m[i].New.End -= gap
	for j := i + 1; j < len(m); j++ {
		m[j].New.Start -= gap
		m[j].New.End -= gap
	}
}

func pageAlign(off, align uint64) uint64 {
	if (off % align) != 0 {
		off += align - (off % align)
	}
	return off
}

// pointerAlignPad returns the number of zero bytes needed to
// align currentLen up to the next multiple of ptrSize.
func pointerAlignPad(currentLen int, ptrSize uint64) int {
	rem := uint64(currentLen) % ptrSize
	if rem == 0 {
		return 0
	}
	return int(ptrSize - rem)
}

func (f *File) textSegmentFirstSectionRelOff(inCache bool) (uint64, error) {
	textSeg := f.Segment("__TEXT")
	if textSeg == nil {
		return 0, nil
	}
	first := ^uint64(0)
	for i := uint32(0); i < textSeg.Nsect; i++ {
		idx := uint64(textSeg.Firstsect) + uint64(i)
		if idx >= uint64(len(f.Sections)) {
			return 0, fmt.Errorf("__TEXT section index %d out of range", idx)
		}
		sec := f.Sections[int(idx)]
		if sec.Size == 0 || zeroFillContains(sec, sec.Addr, sec.Size) {
			continue
		}
		rel, err := textSectionRelativeOffset(textSeg, sec, inCache)
		if err != nil {
			return 0, err
		}
		first = min(first, rel)
	}
	if first == ^uint64(0) {
		return 0, nil
	}
	return first, nil
}

func textSectionRelativeOffset(
	seg *Segment, sec *types.Section, inCache bool,
) (uint64, error) {
	base, location, kind := seg.Offset, uint64(sec.Offset), "offset"
	if inCache {
		base, location, kind = seg.Addr, sec.Addr, "address"
	}
	if location < base {
		return 0, fmt.Errorf("__TEXT section %s %s %#x precedes segment %s %#x",
			sec.Name, kind, location, kind, base)
	}
	if location == base {
		return 0, fmt.Errorf("__TEXT section %s overlaps the Mach-O header", sec.Name)
	}
	return location - base, nil
}

func textSegmentWriteStart(
	firstSectionRelOff, endOfLoadsOffset, dataLen uint64,
) (uint64, error) {
	if firstSectionRelOff != 0 && endOfLoadsOffset > firstSectionRelOff {
		return 0, fmt.Errorf("load commands overlap first __TEXT section at %#x",
			firstSectionRelOff)
	}
	dataStart := max(endOfLoadsOffset, firstSectionRelOff)
	if dataStart > dataLen {
		return 0, fmt.Errorf("__TEXT data start %#x exceeds segment data length %#x", dataStart, dataLen)
	}
	return dataStart, nil
}

// ExportOption configures File.Export.
type ExportOption func(*exportOptions)

type exportOptions struct {
	addressOnlyBinds bool
	references       []*types.SplitInfoEntry
}

// WithReferences passes the split-segment references of a cached image, e.g.
// recovered from a kernel collection. With them, Export packs the segments
// into a contiguous layout at baseAddress, rewrites the references and
// recreates the image's chained fixups. Without them, segments keep their
// cache addresses.
func WithReferences(references []*types.SplitInfoEntry) ExportOption {
	return func(o *exportOptions) { o.references = references }
}

// WithAddressOnlyBinds names binds only by the address of the extra symbols
// passed to Export. Use it when those names are synthetic (for example for a
// stripped kernel collection): the heuristics that pick among real aliases by
// C++ owner or pointer-auth discriminator would otherwise misfire on them.
func WithAddressOnlyBinds() ExportOption {
	return func(o *exportOptions) { o.addressOnlyBinds = true }
}

// Export exports an in-memory or cached dylib|kext MachO to a file
// This should not alter the file itself.
func (f *File) Export(path string, dcf *fixupchains.DyldChainedFixups, baseAddress uint64, locals []Symbol, opts ...ExportOption) (err error) {
	var options exportOptions
	for _, opt := range opts {
		opt(&options)
	}
	references := options.references
	pack := len(references) > 0
	// First Phase: Building of a Segment Map
	segMap, fileHeader, loadData, err := f.createExportFileLayout(baseAddress, pack)
	if err != nil {
		return err
	}
	// The file layout is fixed now!
	// No segment shifting below!
	// No new load commands, etc
	// Only the last segment can grow (LINKEDIT)

	// Second Phase: Writing the content
	newFileData, exportFile, err := f.createExportFile(segMap, fileHeader, loadData)
	if err != nil {
		return err
	}

	// Third Phase: Patching the content
	exportFile.exportAddressOnlyBinds = options.addressOnlyBinds
	newFileData, err = f.patchExportFile(segMap, newFileData, exportFile, dcf, locals, references, pack)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(path), os.ModePerm); err != nil {
		return fmt.Errorf("failed to create directory for %s: %w", path, err)
	}

	if err := os.WriteFile(path, newFileData, 0755); err != nil {
		return fmt.Errorf("failed to write exported MachO to file %s: %w", path, err)
	}

	return nil
}

func (f *File) createExportFileLayout(
	baseAddress uint64, pack bool,
) (exportSegMap, *types.FileHeader, []byte, error) {
	if pack && (f.Magic != types.Magic64 || f.CPU != types.CPUArm64) {
		return nil, nil, nil, fmt.Errorf(
			"reference-based export is unsupported for %s", f.CPU,
		)
	}
	// Initial Layout
	segMap, err := f.createExportSegmentMap(baseAddress, pack)
	if err != nil {
		return nil, nil, nil, err
	}

	loads, err := f.createExportLoads(segMap, pack)
	if err != nil {
		return nil, nil, nil, err
	}

	var loadData bytes.Buffer
	if err := f.writeLoadCommands(&loadData, loads); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to write load commands: %w", err)
	}
	if uint64(max(len(loads), loadData.Len())) > math.MaxUint32 {
		return nil, nil, nil, fmt.Errorf("exported load commands exceed Mach-O header limits")
	}
	fileHeader := f.FileHeader
	fileHeader.Flags &= 0x7FFFFFFF // remove in-cache bit
	fileHeader.NCommands = uint32(len(loads))
	fileHeader.SizeCommands = uint32(loadData.Len())
	return segMap, &fileHeader, loadData.Bytes(), nil
}

// createExportLoads returns the load commands of the exported image.
func (f *File) createExportLoads(segMap exportSegMap, pack bool) ([]Load, error) {
	inCache := f.Flags.DylibInCache()
	if inCache {
		if err := f.checkCachePayloads(segMap); err != nil {
			return nil, err
		}
	}
	loads, err := f.optimizeLoadCommands(segMap, inCache)
	if err != nil {
		return nil, fmt.Errorf("failed to optimize load commands: %w", err)
	}
	if pack {
		loads = addDyldChainedFixupsLoad(loads)
		loads = addSplitSegmentInfoLoad(loads)
		loads = orderLoadsLikeLinker(loads)
	} else if inCache {
		// Neither payload is reconstructed without references. In particular,
		// older shared caches can carry invalid split-info offsets.
		loads = removeLoad(loads, types.LC_DYLD_CHAINED_FIXUPS)
		loads = removeLoad(loads, types.LC_SEGMENT_SPLIT_INFO)
	}
	return loads, nil
}

// createExportSegmentMap returns the layout of the exported image. pack asks for a
// contiguous one at baseAddress; otherwise the segments keep their addresses.
func (f *File) createExportSegmentMap(baseAddress uint64, pack bool) (exportSegMap, error) {
	if pack {
		segMap := f.createContiguousSegmentMap(baseAddress)
		if err := f.fitCacheLinkedit(segMap); err != nil {
			return nil, err
		}
		// Resize before cloning load commands so the exported section and
		// segment metadata include the generated auth stubs.
		return segMap, f.resizeAuthStubs(segMap)
	}
	if f.Flags.DylibInCache() {
		segMap := f.createCacheAddressSegmentMap()
		return segMap, f.fitCacheLinkedit(segMap)
	}
	if segMap, wellFormed := f.createIdentitySegmentMap(); wellFormed {
		return segMap, nil
	}
	// E.g. an app spliced out of firmware: lay its segments out afresh.
	return f.createCacheAddressSegmentMap(), nil
}

func (f *File) createExportFile(
	segMap exportSegMap, fileHeader *types.FileHeader, loadData []byte,
) ([]byte, *File, error) {
	firstSection, err := f.textSegmentFirstSectionRelOff(f.Flags.DylibInCache())
	if err != nil {
		return nil, nil, err
	}
	if err := f.checkExportSegments(segMap); err != nil {
		return nil, nil, err
	}
	size, err := segMap.dataEnd()
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	buf.Grow(size)

	if err := fileHeader.Write(&buf, f.ByteOrder); err != nil {
		return nil, nil, fmt.Errorf("failed to write file header to buffer: %v", err)
	}

	buf.Write(loadData)
	endOfLoadsOffset := uint64(buf.Len())

	// Write out segment data to buffer
	// The map is in layout order: file order for an image exported onto itself,
	// load command order otherwise.
	for i, smi := range segMap {
		if err := f.writeExportSegment(&buf, smi, firstSection, endOfLoadsOffset); err != nil {
			return nil, nil, err
		}
		segMap[i].data = nil // a cache __LINKEDIT can take up hundreds of megabytes
	}

	data := buf.Bytes()
	exportFile, err := NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, nil, fmt.Errorf("Failed to create export File: %w", err)
	}

	return data, exportFile, nil
}

// writeExportSegment writes the data of a segment at its place in the exported
// file. The header and load commands, which end at endOfLoads, are written already.
func (f *File) writeExportSegment(
	buf *bytes.Buffer, smi segMapInfo, firstSection, endOfLoads uint64,
) error {
	seg := f.Segment(smi.Name)
	if seg == nil || seg.Filesz == 0 {
		return nil
	}
	dat, err := f.exportSegmentData(seg, smi)
	if err != nil {
		return err
	}
	padBuffer(buf, smi.New.Start)
	if seg.Name == "__TEXT" {
		dataStart, err := textSegmentWriteStart(firstSection, endOfLoads, uint64(len(dat)))
		if err != nil {
			return err
		}
		buf.Write(make([]byte, dataStart-endOfLoads))
		dat = dat[dataStart:]
	}
	buf.Write(dat)
	padBuffer(buf, smi.New.End) // page-aligned
	return nil
}

// padBuffer appends zeros to buf until it is size bytes long.
func padBuffer(buf *bytes.Buffer, size uint64) {
	if n := uint64(buf.Len()); n < size {
		buf.Write(make([]byte, size-n))
	}
}

func (f *File) exportSegmentData(seg *Segment, smi segMapInfo) ([]byte, error) {
	if smi.data != nil {
		return smi.data, nil
	}
	dat := make([]byte, min(smi.OrigFilesz, smi.New.Size(false)))
	if _, err := f.readSegmentData(seg, dat); err != nil {
		return nil, err
	}
	return dat, nil
}

// fitCacheLinkedit reads the __LINKEDIT of a cache image and lays segMap out for
// the data that exists. Old shared caches give every image one __LINKEDIT that
// runs past the end of the cache file. It is rebuilt later, so the part that
// exists is enough, unless a load command has its payload in the missing part: then
// the export fails instead of making up the payload. If no part exists,
// checkExportSegments rejects the image.
func (f *File) fitCacheLinkedit(segMap exportSegMap) error {
	for i := range segMap {
		seg := f.Segment(segMap[i].Name)
		declared := segMap[i].OrigFilesz
		if seg == nil || !f.isCacheLinkedit(seg) || declared == 0 {
			continue
		}
		dat, err := f.readExistingData(seg, declared)
		if err != nil {
			return err
		}
		size := uint64(len(dat))
		if size == 0 {
			continue
		}
		if size < declared {
			slog.Debug("cache __LINKEDIT runs past the end of its file; exporting what exists",
				"read", size, "declared", declared)
		}
		segMap[i].data = dat
		segMap.shrinkData(i, size, f.pageSize())
	}
	return nil
}

// payloadRange is the place in the source file of data that a load command uses.
type payloadRange struct{ offset, size uint64 }

// lacksPayload reports whether p starts in the source segment but is not all in
// the part of its data that exists.
func (i segMapInfo) lacksPayload(p payloadRange) bool {
	if p.size == 0 || p.offset < i.Old.Start || p.offset > i.Old.End {
		return false
	}
	start := p.offset - i.Old.Start
	return start > i.OrigFilesz || p.size > i.OrigFilesz-start
}

// checkCachePayloads makes sure that the part of a cache __LINKEDIT that exists has
// the payloads that the export reads. Reading them from the new layout does not show
// that: page padding and the next segment follow that part.
func (f *File) checkCachePayloads(segMap exportSegMap) error {
	linkedit, ok := segMap.Lookup("__LINKEDIT")
	if !ok {
		return nil
	}
	for _, load := range f.Loads {
		for _, p := range f.cachePayloads(load) {
			if linkedit.lacksPayload(p) {
				return fmt.Errorf("%s data at %#x (%#x bytes) is past the end of the image's "+
					"__LINKEDIT, which has %#x bytes at %#x",
					load.Command(), p.offset, p.size, linkedit.OrigFilesz, linkedit.Old.Start)
			}
		}
	}
	return nil
}

// cachePayloads returns the link-edit data of load that the export of a cache image
// reads. It does not read chained fixups or split info, which it drops or recreates.
func (f *File) cachePayloads(load Load) []payloadRange {
	switch l := load.(type) {
	case *Symtab:
		entrySize := binary.Size(types.Nlist32{})
		if f.is64bit() {
			entrySize = binary.Size(types.Nlist64{})
		}
		return []payloadRange{
			{uint64(l.Symoff), uint64(l.Nsyms) * uint64(entrySize)},
			{uint64(l.Stroff), uint64(l.Strsize)},
		}
	case *Dysymtab:
		return []payloadRange{{uint64(l.Indirectsymoff), uint64(l.Nindirectsyms) * sizeOfInt32}}
	case *DyldInfo:
		return dyldInfoPayloads(&l.DyldInfoCmd)
	case *DyldInfoOnly:
		return dyldInfoPayloads(&l.DyldInfoCmd)
	}
	return []payloadRange{singlePayload(load)}
}

func dyldInfoPayloads(info *types.DyldInfoCmd) []payloadRange {
	return []payloadRange{
		{uint64(info.RebaseOff), uint64(info.RebaseSize)},
		{uint64(info.BindOff), uint64(info.BindSize)},
		{uint64(info.WeakBindOff), uint64(info.WeakBindSize)},
		{uint64(info.LazyBindOff), uint64(info.LazyBindSize)},
		{uint64(info.ExportOff), uint64(info.ExportSize)},
	}
}

// singlePayload is cachePayloads for a load command that has at most one payload.
func singlePayload(load Load) payloadRange {
	switch l := load.(type) {
	case *CodeSignature:
		return payloadRange{uint64(l.Offset), uint64(l.Size)}
	case *DataInCode:
		return payloadRange{uint64(l.Offset), uint64(l.Size)}
	case *DyldExportsTrie:
		return payloadRange{uint64(l.Offset), uint64(l.Size)}
	case *FunctionStarts:
		return payloadRange{uint64(l.Offset), uint64(l.Size)}
	case *FunctionVariants:
		return payloadRange{uint64(l.Offset), uint64(l.Size)}
	case *FunctionVariantFixups:
		return payloadRange{uint64(l.Offset), uint64(l.Size)}
	case *LazyLoadDylibInfo:
		return payloadRange{uint64(l.Offset), uint64(l.Size)}
	}
	return payloadRange{}
}

// readExistingData reads the size bytes that seg declares, or as many of them as
// exist. Each read is of a few times the data that the one before it found. It
// starts over because only the start of seg is certain to be a valid address:
// the rest can be past the end of the cache's mapping but still in its file.
func (f *File) readExistingData(seg *Segment, size uint64) ([]byte, error) {
	const firstRead, growth = 64 << 10, 4
	for next := uint64(firstRead); ; next *= growth {
		dat := make([]byte, min(next, size))
		n, err := f.readSegmentData(seg, dat)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if err != nil || uint64(len(dat)) == size {
			return dat[:max(n, 0)], nil
		}
	}
}

func (f *File) patchExportFile(segMap exportSegMap, exportData []byte, exportFile *File, dcf *fixupchains.DyldChainedFixups, locals []Symbol, references []*types.SplitInfoEntry, pack bool) ([]byte, error) {
	inCache := f.FileHeader.Flags.DylibInCache()
	if !inCache {
		return exportData, nil
	}

	// The exported file re-reads its symbol table from the source LINKEDIT.
	// Keep names the caller corrected on f (e.g. renamings done by the cache
	// builder) so they reach the rebuilt symbol table.
	if f.Symtab != nil && exportFile.Symtab != nil && len(f.Symtab.Syms) == len(exportFile.Symtab.Syms) {
		for i := range exportFile.Symtab.Syms {
			exportFile.Symtab.Syms[i].Name = f.Symtab.Syms[i].Name
		}
	}

	var binds map[uint64]Symbol
	var rebases, others map[uint64]uint64
	var auths map[uint64]chainedFixupAuth
	if pack {
		if kept := f.keptAuthStubs(); kept != nil {
			if err := exportFile.repointAuthStubs(kept, segMap, exportData); err != nil {
				return nil, err
			}
		} else if err := exportFile.writeAuthStubs(exportData); err != nil {
			return nil, err
		}

		// Patch relative references
		var sourceSymbols []Symbol
		if f.Symtab != nil {
			sourceSymbols = f.Symtab.Syms
		}
		var err error
		binds, rebases, others, auths, err = exportFile.adjustReferencesWithSourceSymbols(segMap, exportData, locals, sourceSymbols, references)
		if err != nil {
			return nil, err
		}
		if err := exportFile.clearKmodInfoCacheFields(segMap, exportData, locals); err != nil {
			return nil, err
		}
		if err := exportFile.restoreFIPSHMAC(exportData); err != nil {
			return nil, err
		}
	}

	// Recreate LINKEDIT segment
	functionStarts, err := f.remappedFunctionStarts(segMap)
	if err != nil {
		return nil, err
	}
	exportData, err = exportFile.optimizeLinkedit(exportData, segMap, locals, references, binds, rebases, others, auths, functionStarts, pack)
	if err != nil {
		return nil, err
	}

	return exportData, nil
}

// restoreFIPSHMAC reproduces the kernel-collection builder's final FIPS seal:
// HMAC-SHA256 of the post-rewrite __text section with the one-byte key {0}.
func (f *File) restoreFIPSHMAC(exportData []byte) error {
	seal := f.Section("__TEXT", "__fips_hmacs")
	if seal == nil {
		return nil
	}
	text := f.Section("__TEXT", "__text")
	if text == nil {
		text = f.Section("__TEXT_EXEC", "__text")
	}
	if text == nil {
		return fmt.Errorf("cannot seal __fips_hmacs without a __text section")
	}
	if seal.Size < sha256.Size {
		return fmt.Errorf("__fips_hmacs is %d bytes; need at least %d", seal.Size, sha256.Size)
	}
	textEnd := uint64(text.Offset) + text.Size
	sealEnd := uint64(seal.Offset) + sha256.Size
	if textEnd > uint64(len(exportData)) || sealEnd > uint64(len(exportData)) {
		return fmt.Errorf("FIPS sections exceed exported data bounds")
	}
	mac := hmac.New(sha256.New, []byte{0})
	_, _ = mac.Write(exportData[text.Offset:textEnd])
	copy(exportData[seal.Offset:sealEnd], mac.Sum(nil))
	return nil
}

func (f *File) clearKmodInfoCacheFields(segMap exportSegMap, exportData []byte, extra ...[]Symbol) error {
	var candidates []Symbol
	if f.Symtab != nil {
		candidates = append(candidates, f.Symtab.Syms...)
	}
	// Stripped collections carry no _kmod_info symbol; callers pass it in.
	for _, syms := range extra {
		candidates = append(candidates, syms...)
	}
	for _, sym := range candidates {
		if sym.Name != "_kmod_info" || !sym.Type.IsDefinedInSection() {
			continue
		}
		address, err := segMap.RemapAddress(sym.Value)
		if err != nil {
			return fmt.Errorf("failed to remap _kmod_info at %#x: %w", sym.Value, err)
		}
		offset, err := f.GetOffset(address)
		if err != nil {
			return fmt.Errorf("failed to locate recovered _kmod_info: %w", err)
		}
		// kmutil fills address and size in the cached kmod_info. The
		// standalone KEXT stores zero for both 64-bit fields. kmod_info is
		// packed to 4-byte alignment, placing them at 0x9c and 0xa4.
		const cacheFieldsOffset = uint64(0x9c)
		const cacheFieldsSize = uint64(16)
		start := offset + cacheFieldsOffset
		end := start + cacheFieldsSize
		if end > uint64(len(exportData)) {
			return fmt.Errorf("_kmod_info cache fields exceed exported file size")
		}
		clear(exportData[start:end])
		return nil
	}
	return nil
}

// createCacheAddressSegmentMap keeps every segment at its cache address and
// only lays out the file offsets back to back. Sizes are rounded up to a page
// but stop where the next segment starts in memory: the cache packs segments
// closer than a page, and an overlap hides the next segment's data from
// readers that resolve an address to the first segment containing it.
func (f *File) createCacheAddressSegmentMap() exportSegMap {
	pgSz := f.pageSize()
	segs := f.Segments()
	var starts []uint64
	for _, seg := range segs {
		if seg.Memsz > 0 {
			starts = append(starts, seg.Addr)
		}
	}
	slices.Sort(starts)
	var fileMap exportSegMap
	var newSegOffset uint64
	for _, seg := range segs {
		filesz := pageAlign(seg.Filesz, pgSz)
		memsz := pageAlign(seg.Memsz, pgSz)
		if seg.Name != "__LINKEDIT" {
			room := roomBeforeNextSegment(starts, seg.Addr)
			filesz = min(filesz, max(room, seg.Filesz))
			memsz = min(memsz, max(room, seg.Memsz))
		}
		fileMap = append(fileMap, segMapInfo{
			Name: seg.Name,
			Old: segInfo{
				Start:     seg.Offset,
				End:       seg.Offset + seg.Filesz,
				VirtStart: seg.Addr,
				VirtEnd:   seg.Addr + seg.Memsz,
			},
			New: segInfo{
				Start:     newSegOffset,
				End:       newSegOffset + filesz,
				VirtStart: seg.Addr,
				VirtEnd:   seg.Addr + memsz,
			},
			OrigMemsz:  seg.Memsz,
			OrigFilesz: seg.Filesz,
		})
		// File offsets stay page aligned; the gap after a capped segment is
		// written as zeros.
		newSegOffset += pageAlign(seg.Filesz, pgSz)
	}
	return fileMap
}

// roomBeforeNextSegment returns the distance from addr to the lowest of the
// sorted segment starts above it, or the largest uint64 when none is above.
func roomBeforeNextSegment(starts []uint64, addr uint64) uint64 {
	i := sort.Search(len(starts), func(i int) bool { return starts[i] > addr })
	if i == len(starts) {
		return math.MaxUint64
	}
	return starts[i] - addr
}

// createIdentitySegmentMap maps a well-formed on-disk image onto itself, so
// that it is exported byte for byte and its code signature stays valid. It
// reports false unless __TEXT starts the file and the segments follow it page
// by page, which leaves any other image (e.g. an app spliced out of firmware)
// to be laid out afresh.
func (f *File) createIdentitySegmentMap() (exportSegMap, bool) {
	pgSz := f.pageSize()
	var fileMap exportSegMap
	var next uint64
	for _, seg := range f.segmentsInFileOrder() {
		if seg.Filesz > 0 {
			if seg.Offset != next || (next == 0 && seg.Name != "__TEXT") {
				return nil, false
			}
			next += pageAlign(seg.Filesz, pgSz)
		}
		same := segInfo{
			Start:     seg.Offset,
			End:       seg.Offset + seg.Filesz,
			VirtStart: seg.Addr,
			VirtEnd:   seg.Addr + seg.Memsz,
		}
		fileMap = append(fileMap, segMapInfo{
			Name: seg.Name, Old: same, New: same,
			OrigMemsz: seg.Memsz, OrigFilesz: seg.Filesz,
		})
	}
	return fileMap, true
}

func (f *File) createContiguousSegmentMap(baseAddress uint64) exportSegMap {
	pgSz := f.pageSize()
	var fileMap exportSegMap
	var newSegOffset uint64
	var newSegAddr uint64 = baseAddress
	for _, seg := range f.Segments() {
		virtStart, virtEnd := newSegAddr, newSegAddr+pageAlign(seg.Memsz, pgSz)
		if seg.isUnmapped() {
			virtStart, virtEnd = seg.Addr, seg.Addr
		}
		segMap := segMapInfo{
			Name: seg.Name,
			Old: segInfo{
				Start:     seg.Offset,
				End:       seg.Offset + seg.Filesz,
				VirtStart: seg.Addr,
				VirtEnd:   seg.Addr + seg.Memsz,
			},
			New: segInfo{
				Start:     newSegOffset,
				End:       newSegOffset + pageAlign(seg.Filesz, pgSz),
				VirtStart: virtStart,
				VirtEnd:   virtEnd,
			},
			OrigMemsz:  seg.Memsz,
			OrigFilesz: seg.Filesz,
		}
		fileMap = append(fileMap, segMap)
		newSegOffset += pageAlign(seg.Filesz, pgSz)
		newSegAddr += pageAlign(seg.Memsz, pgSz)
	}
	return fileMap
}

// sha256SpecialSlots returns the special slots of the first SHA-256 code
// directory. codesign.Sign writes a single SHA-256 directory, so slot hashes of
// any other digest can be neither compared with its hashes nor copied into it;
// without a SHA-256 directory the new signature starts from empty slots.
func sha256SpecialSlots(dirs []ctypes.CodeDirectory) []ctypes.SpecialSlot {
	for _, cd := range dirs {
		if cd.Header.HashType == ctypes.HASHTYPE_SHA256 {
			return cd.SpecialSlots
		}
	}
	return nil
}

func (f *File) CodeSign(config *codesign.Config) error {
	config.InitSlotHashes() // initialize slot hashes with default empty slot hashes

	config.IsMain = f.Type == types.MH_EXECUTE

	text := f.Segment("__TEXT")
	if text == nil {
		return fmt.Errorf("failed to find __TEXT segment")
	}
	config.TextOffset = uint64(text.Offset)
	config.TextSize = uint64(text.Filesz)

	// check if there is an embedded Info.plist
	if infoPlist, err := f.GetEmbeddedInfoPlist(); err == nil {
		config.InfoPlist = infoPlist
	}

	linkedit := f.Segment("__LINKEDIT")
	if linkedit == nil {
		return fmt.Errorf("failed to find __LINKEDIT segment")
	}

	if config.ResourceDirSlotHash != nil {
		config.SlotHashes.ResourceDir = config.ResourceDirSlotHash
	}

	cs := f.CodeSignature()
	if cs != nil {
		f.importSignatureSettings(cs, config)
	} else {
		var err error
		if cs, err = f.addCodeSignature(linkedit, config); err != nil {
			return err
		}
	}
	return f.writeCodeSignature(cs, linkedit, config)
}

// importSignatureSettings fills the settings that config leaves unset from the
// existing code signature.
func (f *File) importSignatureSettings(cs *CodeSignature, config *codesign.Config) {
	if len(cs.CodeDirectories) == 0 {
		return
	}
	cd := &cs.CodeDirectories[0]
	if config.ID == "" {
		config.ID = cd.ID
	}
	if config.TeamID == "" {
		config.TeamID = cd.TeamID
	}
	if config.RuntimeVersion == 0 {
		config.RuntimeVersion = cd.Header.Runtime
	}
	if config.RuntimeVersion == 0 {
		config.RuntimeVersion = f.sdkVersion()
	}
	importSignedContents(cs, config)
}

// importSignedContents fills the entitlements and special slots that config
// leaves unset from the existing code signature.
func importSignedContents(cs *CodeSignature, config *codesign.Config) {
	if config.Entitlements == nil {
		config.Entitlements = []byte(cs.Entitlements)
	}
	if config.EntitlementsDER == nil {
		config.EntitlementsDER = []byte(cs.EntitlementsDER)
	}
	if config.SpecialSlots == nil {
		config.SpecialSlots = sha256SpecialSlots(cs.CodeDirectories)
	}
}

// addCodeSignature adds the load command of a new code signature that follows
// the data of linkedit.
func (f *File) addCodeSignature(
	linkedit *Segment, config *codesign.Config,
) (*CodeSignature, error) {
	if config.ID == "" {
		return nil, fmt.Errorf("you must supply an ID")
	}
	if config.Flags&ctypes.RUNTIME == 0 {
		config.RuntimeVersion = 0
	} else if config.RuntimeVersion == 0 {
		config.RuntimeVersion = f.sdkVersion()
	}
	end := linkedit.Offset + linkedit.Filesz // the sum of two valid file offsets fits
	if end > math.MaxUint32-7 {              // leaves room to align it
		return nil, fmt.Errorf("segment %s declares data up to %#x, "+
			"past the largest code signature offset", linkedit.Name, end)
	}
	cs := &CodeSignature{
		CodeSignatureCmd: types.CodeSignatureCmd{
			LoadCmd: types.LC_CODE_SIGNATURE,
			Len:     uint32(binary.Size(types.CodeSignatureCmd{})),
		},
	}
	cs.Offset = pointerAlign(uint32(end))
	f.AddLoad(cs)
	return f.CodeSignature(), nil
}

// sdkVersion returns the SDK version of the build or minimum version load
// command, or 0 if there is neither.
func (f *File) sdkVersion() types.Version {
	if bvs := f.BuildVersions(); len(bvs) > 0 {
		return bvs[0].Sdk
	}
	if vm := f.VersionMin(); vm != nil {
		return vm.Sdk
	}
	return 0
}

// writeCodeSignature signs the file and rebuilds the __LINKEDIT data with the
// new signature at cs.Offset.
func (f *File) writeCodeSignature(
	cs *CodeSignature, linkedit *Segment, config *codesign.Config,
) error {
	ledata, used, err := f.linkeditBeforeSignature(cs, linkedit)
	if err != nil {
		return err
	}
	config.CodeSize = uint64(cs.Offset)
	f.ledata = bytes.NewBuffer(ledata) // for saving later

	// update __LINKEDIT segment sizes
	newSize := uint64(len(ledata)) + codesign.EstimateCodeSignatureSize(config)
	linkedit.Filesz = pageAlign(newSize, f.pageSize())
	linkedit.Memsz = pageAlign(linkedit.Filesz, f.pageSize())
	// update LC_CODE_SIGNATURE size
	cs.Size = uint32((linkedit.Offset + linkedit.Filesz) - uint64(cs.Offset))

	data, err := f.signedData(cs.Offset, used)
	if err != nil {
		return err
	}

	// sign data and add it to the new LINKEDIT segment
	csdata, err := codesign.Sign(bytes.NewReader(data), config)
	if err != nil {
		return fmt.Errorf("failed to create codesignature data: %v", err)
	}
	if _, err := f.ledata.Write(csdata); err != nil {
		return fmt.Errorf("failed to write codesign data to linkedit segment data: %v", err)
	}

	if linkedit.Filesz < uint64(f.ledata.Len()) {
		return fmt.Errorf("new linkedit data is larger than expected")
	}
	padding := linkedit.Filesz - uint64(f.ledata.Len())
	if _, err := f.ledata.Write(make([]byte, padding)); err != nil {
		return fmt.Errorf("failed to write linkedit segment padding: %v", err)
	}
	return nil
}

// linkeditBeforeSignature returns the __LINKEDIT data before any existing code
// signature, padded with zeroes up to the start of a new one, and the file offset
// at which that data ends without the padding.
func (f *File) linkeditBeforeSignature(
	cs *CodeSignature, linkedit *Segment,
) (ledata []byte, end uint64, err error) {
	if uint64(cs.Offset) < linkedit.Offset {
		return nil, 0, fmt.Errorf("code signature offset %#x is before the __LINKEDIT offset %#x",
			cs.Offset, linkedit.Offset)
	}
	room := uint64(cs.Offset) - linkedit.Offset
	size := min(room, linkedit.Filesz)
	end = linkedit.Offset + size
	if err := f.checkSignedData(end, uint64(cs.Offset)); err != nil {
		return nil, 0, fmt.Errorf("file ends before the code signature at offset %#x, "+
			"after the %#x bytes of segment %s: %w",
			cs.Offset, linkedit.Filesz, linkedit.Name, err)
	}
	ledata = make([]byte, room)
	if _, err := f.readSegmentData(linkedit, ledata[:size]); err != nil {
		return nil, 0, err
	}
	return ledata, end, nil
}

// checkSignedData makes sure that the file has the data before a signature at
// offset, so that a wrong offset or size fails before memory is allocated for
// it. The segments' data ends at end. Only alignment padding can be missing.
func (f *File) checkSignedData(end, offset uint64) error {
	const signatureAlign = 16
	if offset-end >= signatureAlign {
		end = offset
	}
	if end == 0 {
		return nil
	}
	_, err := f.readPayload(end-1, 1)
	return err
}

// signedData returns the size bytes that the signature covers: the first used
// bytes of the file, zero padding, and in place of the old header the modified
// one with its load commands.
func (f *File) signedData(size uint32, used uint64) ([]byte, error) {
	data := make([]byte, size)
	if n, err := f.ReadAt(data[:used], 0); fullRead(n, int(used), err) != nil {
		return nil, fmt.Errorf("failed to read codesign data: %v", err)
	}
	var buf bytes.Buffer
	if err := f.FileHeader.Write(&buf, f.ByteOrder); err != nil {
		return nil, fmt.Errorf("failed to write updated header: %v", err)
	}
	if err := f.writeLoadCommands(&buf, f.Loads); err != nil {
		return nil, fmt.Errorf("failed to write updated load commands: %v", err)
	}
	copy(data, buf.Bytes())
	return data, nil
}

func (f *File) Save(outpath string) error {
	var buf bytes.Buffer
	if err := f.SaveBuffer(&buf); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(outpath), os.ModePerm); err != nil {
		return fmt.Errorf("failed to create directory for %s: %w", outpath, err)
	}

	if err := os.WriteFile(outpath, buf.Bytes(), 0755); err != nil {
		return fmt.Errorf("failed to save MachO to file %s: %w", outpath, err)
	}

	return nil
}

// segmentsInFileOrder returns the segments by file offset. Load command order
// need not match it: Go places __DWARF before __LINKEDIT in the file. The
// segment that leads the load commands holds the Mach-O header and is written
// first, so an image whose file does not start with it (e.g. one embedded in
// firmware) keeps load command order.
func (f *File) segmentsInFileOrder() Segments {
	segs := f.Segments()
	lead := slices.IndexFunc(segs, func(seg *Segment) bool { return seg.Filesz > 0 })
	for _, seg := range segs {
		if lead >= 0 && seg.Filesz > 0 && seg.Offset < segs[lead].Offset {
			return segs
		}
	}
	slices.SortStableFunc(segs, func(a, b *Segment) int { return cmp.Compare(a.Offset, b.Offset) })
	return segs
}

// isCacheLinkedit reports whether seg is the __LINKEDIT of a cache image. Its
// data may run past the end of the cache file (see fitCacheLinkedit).
func (f *File) isCacheLinkedit(seg *Segment) bool {
	return f.Flags.DylibInCache() && seg.Name == "__LINKEDIT"
}

// checkExportSegments makes sure that the data of the segments exists before
// their declared sizes are used to allocate memory.
func (f *File) checkExportSegments(segMap exportSegMap) error {
	for _, smi := range segMap {
		seg := f.Segment(smi.Name)
		if seg == nil {
			continue
		}
		var err error
		if f.isCacheLinkedit(seg) {
			err = checkCacheLinkedit(seg, uint64(len(smi.data)))
		} else {
			err = f.checkSegmentData(seg, smi.OrigFilesz)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// checkCacheLinkedit makes sure that the size bytes of data that exist of a cache
// __LINKEDIT are enough. The load commands address link-edit data with 32-bit file
// offsets, so a longer one is malformed and not just cut off by its cache.
func checkCacheLinkedit(seg *Segment, size uint64) error {
	if size == seg.Filesz || size > 0 && seg.Filesz <= math.MaxUint32 {
		return nil
	}
	return fmt.Errorf("segment %s declares %#x bytes of data: only %#x exist",
		seg.Name, seg.Filesz, size)
}

// checkAuthGOT makes sure that the slots of __auth_got exist in the segment that
// contains the section. Its address alone does not show that: another segment can
// have data there.
func (f *File) checkAuthGOT(got *types.Section) error {
	if got.Size == 0 {
		return nil
	}
	var err error
	if seg := f.segmentWithSection(got); seg == nil {
		err = errors.New("no segment contains the section")
	} else if start, end := got.Addr-seg.Addr, min(seg.Memsz, seg.Filesz); got.Addr < seg.Addr ||
		start >= end || got.Size > end-start {
		err = fmt.Errorf("they start at address %#x, but segment %s has %#x bytes at %#x",
			got.Addr, seg.Name, end, seg.Addr)
	} else {
		_, err = f.readAddrRange(got.Addr, got.Size)
	}
	if err != nil {
		return fmt.Errorf("section %s.%s declares %#x bytes of data: %w",
			got.Seg, got.Name, got.Size, err)
	}
	return nil
}

// checkSegmentData makes sure that the size bytes of data that seg declares
// exist, so that a wrong size fails before memory is allocated for it.
func (f *File) checkSegmentData(seg *Segment, size uint64) error {
	if size == 0 {
		return nil
	}
	var err error
	switch {
	case size > math.MaxInt:
		err = fmt.Errorf("larger than the limit of %#x", uint64(math.MaxInt))
	case seg.isUnmapped():
		_, err = f.readPayload(seg.Offset+size-1, 1)
	default:
		if err = checkAddrRange(seg.Addr, size); err == nil {
			err = f.probeSegment(seg, size-1)
		}
	}
	if err != nil {
		return fmt.Errorf("segment %s declares %#x bytes of data: %w", seg.Name, size, err)
	}
	return nil
}

// readSegmentData fills dat from the start of seg. A segment is read by
// address so that cache images resolve to the right sub-cache; an unmapped one
// (e.g. a Go binary's __DWARF) has no address and is read by file offset.
func (f *File) readSegmentData(seg *Segment, dat []byte) (n int, err error) {
	if seg.isUnmapped() {
		n, err = f.cr.ReadAt(dat, int64(seg.Offset))
	} else {
		n, err = f.cr.ReadAtAddr(dat, seg.Addr)
	}
	if err = fullRead(n, len(dat), err); err != nil {
		err = fmt.Errorf("failed to read segment %s data: %w", seg.Name, err)
	}
	return n, err
}

// fullRead returns the error of a ReadAt that read n of size bytes. An
// io.ReaderAt may return io.EOF with a read that ends at the end of its data.
func fullRead(n, size int, err error) error {
	if n == size && err == io.EOF {
		return nil
	}
	if n < size && err == nil {
		return io.EOF
	}
	return err
}

// maxSegmentFileGap bounds the zero padding SaveBuffer writes before a
// segment, so that a crafted file offset cannot make it allocate without limit.
// Linkers only pad segments up to the next page; the largest gap measured
// across 3,700 system binaries, kernelcaches and SEP apps was 0x3d28 bytes.
const maxSegmentFileGap = 1 << 20

func (f *File) SaveBuffer(buf *bytes.Buffer) error {
	if f.Type == types.MH_OBJECT {
		// Only segment data is written, and an object file keeps its symbols
		// and relocations outside its segment.
		return fmt.Errorf("saving an object file is not supported")
	}
	if err := f.FileHeader.Write(buf, f.ByteOrder); err != nil {
		return fmt.Errorf("failed to write file header to buffer: %v", err)
	}

	if err := f.writeLoadCommands(buf, f.Loads); err != nil {
		return fmt.Errorf("failed to write load commands: %v", err)
	}

	endOfLoadsOffset := uint64(buf.Len())

	// Write out segment data to buffer
	for _, seg := range f.segmentsInFileOrder() {
		if seg.Filesz == 0 {
			continue
		}
		if err := f.saveSegment(buf, seg, endOfLoadsOffset); err != nil {
			return err
		}
	}

	return nil
}

// saveSegment writes the data of seg at its file offset. The header and load
// commands, which end at endOfLoads, are written already.
func (f *File) saveSegment(buf *bytes.Buffer, seg *Segment, endOfLoads uint64) error {
	if n := uint64(buf.Len()); n < seg.Offset && seg.Offset-n > maxSegmentFileGap {
		return fmt.Errorf("segment %s starts %#x bytes after the previous one (limit %#x)",
			seg.Name, seg.Offset-n, uint64(maxSegmentFileGap))
	}
	padBuffer(buf, seg.Offset)
	dat, err := f.savedSegmentData(seg)
	if err != nil {
		return err
	}
	if seg.Name == "__TEXT" {
		if uint64(len(dat)) < endOfLoads {
			return fmt.Errorf("load commands end at %#x, past the end of __TEXT (%#x bytes)",
				endOfLoads, len(dat))
		}
		// The header and load commands written above replace its start.
		dat = dat[endOfLoads:]
	}
	buf.Write(dat)
	return nil
}

// savedSegmentData returns the data of seg, which for __LINKEDIT is the data
// that CodeSign rebuilt, if any.
func (f *File) savedSegmentData(seg *Segment) ([]byte, error) {
	if seg.Name == "__LINKEDIT" && f.ledata != nil && f.ledata.Len() > 0 &&
		f.CodeSignature() != nil {
		return f.ledata.Bytes(), nil
	}
	if err := f.checkSegmentData(seg, seg.Filesz); err != nil {
		return nil, err
	}
	dat := make([]byte, seg.Filesz)
	_, err := f.readSegmentData(seg, dat)
	return dat, err
}

func (f *File) optimizeLoadCommands(segMap exportSegMap, inCache bool) ([]Load, error) {
	newLoads := make([]Load, 0)
	for _, l := range f.Loads {
		switch l.Command() {
		case types.LC_SEGMENT:
			fallthrough
		case types.LC_SEGMENT_64:
			seg := l.(*Segment)
			segInfo, ok := segMap.Lookup(seg.Name)
			if !ok {
				continue
			}

			newSeg := seg.Copy()
			newLoads = append(newLoads, newSeg)
			newSeg.Offset = segInfo.New.Start
			newSeg.Filesz = segInfo.New.End - segInfo.New.Start
			newSeg.Addr = segInfo.New.VirtStart
			newSeg.Memsz = segInfo.New.VirtEnd - segInfo.New.VirtStart

			for _, sect := range seg.sections {
				newSect := sect.Copy()
				newSeg.sections = append(newSeg.sections, newSect)

				// Sections move with their own segment. Remapping them by address
				// alone is ambiguous when a cache segment starts where another
				// one ends (e.g. __LASTDATA_CONST right after __DATA_CONST).
				if newSect.Offset != 0 {
					if uint64(sect.Offset) >= segInfo.Old.Start && uint64(sect.Offset) <= segInfo.Old.End {
						newSect.Offset = uint32(segInfo.New.Start + (uint64(sect.Offset) - segInfo.Old.Start))
					} else {
						newOff, err := segMap.RemapOffset(uint64(sect.Offset))
						if err != nil {
							return nil, fmt.Errorf("Failed to remap offset: %w", err)
						}
						newSect.Offset = uint32(newOff)
					}
				}
				switch {
				case sect.Addr >= segInfo.Old.VirtStart && sect.Addr <= segInfo.Old.VirtEnd:
					newSect.Addr = segInfo.New.VirtStart + (sect.Addr - segInfo.Old.VirtStart)
				case seg.Memsz == 0:
					// An unmapped segment (e.g. a Go binary's __DWARF) has no
					// place in the address map; its sections keep their address.
				default:
					newAddr, err := segMap.RemapAddress(uint64(sect.Addr))
					if err != nil {
						return nil, fmt.Errorf("Failed to remap address: %w", err)
					}
					newSect.Addr = newAddr
				}
				// A cache image can reserve a zero-sized section without a file
				// offset and populate it while being linked (notably
				// __auth_stubs). If recovery grew such a file-backed section,
				// derive its offset from its new segment-relative address.
				if newSect.Offset == 0 && newSect.Size != 0 &&
					!newSect.Flags.IsZerofill() && !newSect.Flags.IsGbZerofill() &&
					!newSect.Flags.IsThreadLocalZerofill() {
					newSect.Offset = uint32(newSeg.Offset + (newSect.Addr - newSeg.Addr))
				}
			}
		case types.LC_SYMTAB:
			newLoad := Symtab{SymtabCmd: l.(*Symtab).SymtabCmd}
			newLoads = append(newLoads, &newLoad)

			symoff, err := segMap.RemapLinkeditOffset(uint64(newLoad.Symoff))
			if err != nil {
				return nil, fmt.Errorf("failed to remap symbol offset in %s: %v", l.Command(), err)
			}
			stroff, err := segMap.RemapLinkeditOffset(uint64(newLoad.Stroff))
			if err != nil {
				return nil, fmt.Errorf("failed to remap string offset in %s: %v", l.Command(), err)
			}

			newLoad.Symoff = uint32(symoff)
			newLoad.Stroff = uint32(stroff)
		case types.LC_DYSYMTAB:
			newLoad := Dysymtab{DysymtabCmd: l.(*Dysymtab).DysymtabCmd}
			newLoads = append(newLoads, &newLoad)

			if newLoad.Tocoffset > 0 {
				tocoffset, err := segMap.RemapLinkeditOffset(uint64(newLoad.Tocoffset))
				if err != nil {
					return nil, fmt.Errorf("failed to remap Tocoffset in %s: %v", l.Command(), err)
				}
				newLoad.Tocoffset = uint32(tocoffset)
			}
			if newLoad.Modtaboff > 0 {
				modtaboff, err := segMap.RemapLinkeditOffset(uint64(newLoad.Modtaboff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap Modtaboff in %s: %v", l.Command(), err)
				}
				newLoad.Modtaboff = uint32(modtaboff)
			}
			if newLoad.Extrefsymoff > 0 {
				extrefsymoff, err := segMap.RemapLinkeditOffset(uint64(newLoad.Extrefsymoff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap Extrefsymoff in %s: %v", l.Command(), err)
				}
				newLoad.Extrefsymoff = uint32(extrefsymoff)
			}
			if newLoad.Indirectsymoff > 0 {
				indirectsymoff, err := segMap.RemapLinkeditOffset(uint64(newLoad.Indirectsymoff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap Indirectsymoff in %s: %v", l.Command(), err)
				}
				newLoad.Indirectsymoff = uint32(indirectsymoff)
			}
			if newLoad.Extreloff > 0 {
				extreloff, err := segMap.RemapLinkeditOffset(uint64(newLoad.Extreloff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap Extreloff in %s: %v", l.Command(), err)
				}
				newLoad.Extreloff = uint32(extreloff)
			}
			if newLoad.Locreloff > 0 {
				locreloff, err := segMap.RemapLinkeditOffset(uint64(newLoad.Locreloff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap Locreloff in %s: %v", l.Command(), err)
				}
				newLoad.Locreloff = uint32(locreloff)
			}
		case types.LC_CODE_SIGNATURE:
			newLoad := CodeSignature{CodeSignatureCmd: l.(*CodeSignature).CodeSignatureCmd}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)
		case types.LC_SEGMENT_SPLIT_INFO:
			newLoad := *l.(*SplitInfo)
			if !inCache && newLoad.Size != 0 {
				off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
				if err != nil {
					return nil, fmt.Errorf("failed to remap offset in %s: %w", l.Command(), err)
				}
				newLoad.Offset = uint32(off)
			}
			newLoads = append(newLoads, &newLoad)
		case types.LC_ENCRYPTION_INFO:
			newLoad := EncryptionInfo{EncryptionInfoCmd: l.(*EncryptionInfo).EncryptionInfoCmd}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)
		case types.LC_DYLD_INFO:
			newLoad := DyldInfo{DyldInfoCmd: l.(*DyldInfo).DyldInfoCmd}
			newLoads = append(newLoads, &newLoad)

			if newLoad.RebaseOff > 0 {
				rebaseOff, err := segMap.RemapLinkeditOffset(uint64(newLoad.RebaseOff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap RebaseOff in %s: %v", l.Command(), err)
				}
				newLoad.RebaseOff = uint32(rebaseOff)
			}
			if newLoad.BindOff > 0 {
				bindOff, err := segMap.RemapLinkeditOffset(uint64(newLoad.BindOff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap BindOff in %s: %v", l.Command(), err)
				}
				newLoad.BindOff = uint32(bindOff)
			}
			if newLoad.WeakBindOff > 0 {
				weakBindOff, err := segMap.RemapLinkeditOffset(uint64(newLoad.WeakBindOff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap WeakBindOff in %s: %v", l.Command(), err)
				}
				newLoad.WeakBindOff = uint32(weakBindOff)
			}
			if newLoad.LazyBindOff > 0 {
				lazyBindOff, err := segMap.RemapLinkeditOffset(uint64(newLoad.LazyBindOff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap LazyBindOff in %s: %v", l.Command(), err)
				}
				newLoad.LazyBindOff = uint32(lazyBindOff)
			}
			if newLoad.ExportOff > 0 {
				exportOff, err := segMap.RemapLinkeditOffset(uint64(newLoad.ExportOff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap ExportOff in %s: %v", l.Command(), err)
				}
				newLoad.ExportOff = uint32(exportOff)
			}
		case types.LC_DYLD_INFO_ONLY:
			newLoad := DyldInfoOnly{DyldInfo: DyldInfo{DyldInfoCmd: l.(*DyldInfoOnly).DyldInfoCmd}}
			newLoads = append(newLoads, &newLoad)

			if newLoad.RebaseOff > 0 {
				rebaseOff, err := segMap.RemapLinkeditOffset(uint64(newLoad.RebaseOff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap RebaseOff in %s: %v", l.Command(), err)
				}
				newLoad.RebaseOff = uint32(rebaseOff)
			}
			if newLoad.BindOff > 0 {
				bindOff, err := segMap.RemapLinkeditOffset(uint64(newLoad.BindOff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap BindOff in %s: %v", l.Command(), err)
				}
				newLoad.BindOff = uint32(bindOff)
			}
			if newLoad.WeakBindOff > 0 {
				weakBindOff, err := segMap.RemapLinkeditOffset(uint64(newLoad.WeakBindOff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap WeakBindOff in %s: %v", l.Command(), err)
				}
				newLoad.WeakBindOff = uint32(weakBindOff)
			}
			if newLoad.LazyBindOff > 0 {
				lazyBindOff, err := segMap.RemapLinkeditOffset(uint64(newLoad.LazyBindOff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap LazyBindOff in %s: %v", l.Command(), err)
				}
				newLoad.LazyBindOff = uint32(lazyBindOff)
			}
			if newLoad.ExportOff > 0 {
				exportOff, err := segMap.RemapLinkeditOffset(uint64(newLoad.ExportOff))
				if err != nil {
					return nil, fmt.Errorf("failed to remap ExportOff in %s: %v", l.Command(), err)
				}
				newLoad.ExportOff = uint32(exportOff)
			}
		case types.LC_FUNCTION_STARTS:
			newLoad := FunctionStarts{LinkEditData: LinkEditData{LinkEditDataCmd: l.(*FunctionStarts).LinkEditDataCmd}}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)
		case types.LC_MAIN:
			// EntryOffset is relative to __TEXT segment start, not an absolute
			// file offset, so it does not need remapping.
			newLoad := *l.(*EntryPoint)
			newLoads = append(newLoads, &newLoad)
		case types.LC_DATA_IN_CODE:
			newLoad := DataInCode{DataInCodeCmd: l.(*DataInCode).DataInCodeCmd}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)
		case types.LC_FUNCTION_VARIANTS:
			newLoad := FunctionVariants{LinkEditData: LinkEditData{LinkEditDataCmd: l.(*FunctionVariants).LinkEditDataCmd}}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)
		case types.LC_FUNCTION_VARIANT_FIXUPS:
			newLoad := FunctionVariantFixups{LinkEditData: LinkEditData{LinkEditDataCmd: l.(*FunctionVariantFixups).LinkEditDataCmd}}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)
		case types.LC_LAZY_LOAD_DYLIB_INFO:
			newLoad := LazyLoadDylibInfo{LinkEditData: LinkEditData{LinkEditDataCmd: l.(*LazyLoadDylibInfo).LinkEditDataCmd}}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)
		case types.LC_DYLIB_CODE_SIGN_DRS:
			newLoad := DylibCodeSignDrs{LinkEditData: LinkEditData{LinkEditDataCmd: l.(*DylibCodeSignDrs).LinkEditDataCmd}}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)
		case types.LC_ENCRYPTION_INFO_64:
			newLoad := EncryptionInfo64{EncryptionInfo64Cmd: l.(*EncryptionInfo64).EncryptionInfo64Cmd}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)
		case types.LC_LINKER_OPTIMIZATION_HINT:
			newLoad := LinkerOptimizationHint{LinkEditData: LinkEditData{LinkEditDataCmd: l.(*LinkerOptimizationHint).LinkEditDataCmd}}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)
		case types.LC_DYLD_EXPORTS_TRIE:
			newLoad := DyldExportsTrie{LinkEditData: LinkEditData{LinkEditDataCmd: l.(*DyldExportsTrie).LinkEditDataCmd}}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.Offset = uint32(off)

		case types.LC_DYLD_CHAINED_FIXUPS:
			newLoad := DyldChainedFixups{LinkEditData: LinkEditData{LinkEditDataCmd: l.(*DyldChainedFixups).LinkEditDataCmd}}
			newLoads = append(newLoads, &newLoad)

			if !inCache {
				off, err := segMap.RemapLinkeditOffset(uint64(newLoad.Offset))
				if err != nil {
					return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
				}
				newLoad.Offset = uint32(off)
			}
		case types.LC_FILESET_ENTRY:
			newLoad := FilesetEntry{
				FilesetEntryCmd: l.(*FilesetEntry).FilesetEntryCmd,
				EntryID:         l.(*FilesetEntry).EntryID,
			}
			newLoads = append(newLoads, &newLoad)

			off, err := segMap.RemapOffset(newLoad.FileOffset)
			if err != nil {
				return nil, fmt.Errorf("failed to remap offset in %s: %v", l.Command(), err)
			}
			newLoad.FileOffset = off
		case types.LC_UUID:
			newLoad := UUID{UUIDCmd: l.(*UUID).UUIDCmd}
			newLoads = append(newLoads, &newLoad)
		case types.LC_BUILD_VERSION:
			newLoad := BuildVersion{
				BuildVersionCmd: l.(*BuildVersion).BuildVersionCmd,
				Tools:           make([]types.BuildVersionTool, 0),
			}
			for _, tool := range l.(*BuildVersion).Tools {
				newLoad.Tools = append(newLoad.Tools, tool)
			}
			newLoads = append(newLoads, &newLoad)
		case types.LC_SOURCE_VERSION:
			newLoad := SourceVersion{SourceVersionCmd: l.(*SourceVersion).SourceVersionCmd}
			newLoads = append(newLoads, &newLoad)
		case types.LC_UNIXTHREAD:
			newLoad := UnixThread{Thread: Thread{
				ThreadCmd: l.(*UnixThread).ThreadCmd,
				Threads:   make([]types.ThreadState, 0),
			}}
			for _, thread := range l.(*UnixThread).Threads {
				newData := make([]byte, len(thread.Data))
				copy(newData, thread.Data)

				if f.isArm64() && thread.Flavor == types.ThreadFlavor(types.ARM_THREAD_STATE64) {
					var regs RegsARM64
					if err := binary.Read(bytes.NewReader(thread.Data), f.ByteOrder, &regs); err != nil {
						return nil, err
					}
					if regs.OnlyEntry() {
						// An entry point outside the image (a collection builder
						// invalidates the kernel's) is kept as it is.
						if newPC, err := segMap.RemapAddress(regs.PC); err == nil {
							regs.PC = newPC
						}
					}
					var buf bytes.Buffer
					if err := binary.Write(&buf, f.ByteOrder, &regs); err != nil {
						return nil, err
					}
					newData = buf.Bytes()
				}

				newThread := types.ThreadState{
					Flavor: thread.Flavor,
					Count:  thread.Count,
					Data:   newData,
				}
				newLoad.Threads = append(newLoad.Threads, newThread)
			}
			newLoads = append(newLoads, &newLoad)
		default:
			// Commands without file offsets (dylib, rpath, ...) are kept as is.
			newLoads = append(newLoads, l)
		}
	}
	return newLoads, nil
}

const authStubSize = 4 * sizeOfInt32

// keptAuthStubs returns the image's __auth_stubs when the kernel collection
// kept its stubs (macOS 27 and later): the section has bytes in the
// collection. Earlier collections reserve an empty section without a file
// offset and call other images directly; the export then generates the stubs.
func (f *File) keptAuthStubs() *types.Section {
	stubs := f.Section("__TEXT_EXEC", "__auth_stubs")
	if stubs == nil || stubs.Size == 0 || stubs.Offset == 0 {
		return nil
	}
	return stubs
}

// authStubsSize returns the size of one auth stub for each slot of got, once it is
// sure that the slots exist.
func (f *File) authStubsSize(got *types.Section) (uint64, error) {
	if err := f.checkAuthGOT(got); err != nil {
		return 0, err
	}
	slots := got.Size / f.pointerSize()
	if slots > math.MaxInt/authStubSize {
		return 0, fmt.Errorf("auth stubs for %#x __auth_got slots are too large", slots)
	}
	return slots * authStubSize, nil
}

// resizeAuthStubs makes room in __TEXT_EXEC for the auth stubs that the export
// generates.
func (f *File) resizeAuthStubs(segMap exportSegMap) error {
	if f.keptAuthStubs() != nil {
		return nil
	}
	authGOTSection := f.Section("__DATA_CONST", "__auth_got")
	if authGOTSection == nil {
		return nil
	}

	authStubsSection := f.Section("__TEXT_EXEC", "__auth_stubs")
	if authStubsSection == nil {
		// Usually, the auth stubs section exists with a size of zero.
		return nil
	}

	// We resize the section to fit all auth stubs in it.
	authStubsSize, err := f.authStubsSize(authGOTSection)
	if err != nil {
		return err
	}
	authStubsSection.Size = authStubsSize

	textExecSegmentInfoIndex := slices.IndexFunc(segMap, func(info segMapInfo) bool { return info.Name == "__TEXT_EXEC" })
	if textExecSegmentInfoIndex < 0 {
		return nil
	}
	textExecSegmentInfo := segMap[textExecSegmentInfoIndex]

	largest := math.MaxInt - f.pageSize() // leaves room to align the sum
	if authStubsSize > largest || textExecSegmentInfo.OrigFilesz > largest-authStubsSize {
		return fmt.Errorf("segment %s cannot grow from %#x bytes by %#x bytes of auth stubs",
			textExecSegmentInfo.Name, textExecSegmentInfo.OrigFilesz, authStubsSize)
	}
	requiredFileSize := textExecSegmentInfo.OrigFilesz + authStubsSize
	requiredMemSize := max(textExecSegmentInfo.OrigMemsz, requiredFileSize)
	textExecSegmentInfo.New.End = textExecSegmentInfo.New.Start + pageAlign(requiredFileSize, f.pageSize())
	textExecSegmentInfo.New.VirtEnd = textExecSegmentInfo.New.VirtStart + pageAlign(requiredMemSize, f.pageSize())
	segMap[textExecSegmentInfoIndex] = textExecSegmentInfo
	segMap.RefreshLayout()
	return nil
}

func (f *File) writeAuthStubs(exportData []byte) error {
	authGOTSection := f.Section("__DATA_CONST", "__auth_got")
	if authGOTSection == nil {
		return nil
	}
	authStubsSection := f.Section("__TEXT_EXEC", "__auth_stubs")
	if authStubsSection == nil {
		return nil
	}
	if authGOTSection.Size == 0 || authStubsSection.Size == 0 {
		return nil
	}

	// Section offsets in a fileset image refer to its cache layout.  After
	// exporting, derive the destination from the exported VM map instead of
	// using that stale offset (which can otherwise overwrite the Mach-O header).
	writeOffset, err := f.GetOffset(authStubsSection.Addr)
	if err != nil {
		return fmt.Errorf("failed to locate auth stubs in exported file: %w", err)
	}
	stubsAddr := authStubsSection.Addr
	for gotAddr := authGOTSection.Addr; gotAddr < authGOTSection.Addr+authGOTSection.Size; gotAddr += f.pointerSize() {
		if writeOffset+authStubSize > uint64(len(exportData)) {
			return fmt.Errorf("auth stub at %#x exceeds exported file size", stubsAddr)
		}
		putAuthStub(exportData[writeOffset:], stubsAddr, gotAddr)
		writeOffset += authStubSize
		stubsAddr += authStubSize
	}

	return nil
}

// repointAuthStubs re-encodes every stub the collection kept (stubs, in cache
// addresses) so that it loads its GOT slot at the slot's exported address. The
// slot is decoded from the stub itself: stub i does not always load __auth_got
// slot i (a __weak_auth_got slot can come first, as in IOBufferCopyEngineFamily).
func (f *File) repointAuthStubs(
	stubs *types.Section, segMap exportSegMap, exportData []byte,
) error {
	if stubs.Size%authStubSize != 0 {
		return fmt.Errorf("kept __auth_stubs size %#x is not a multiple of %d", stubs.Size, authStubSize)
	}
	for stub := stubs.Addr; stub < stubs.Addr+stubs.Size; stub += authStubSize {
		newStub, err := segMap.RemapAddress(stub)
		if err != nil {
			return fmt.Errorf("failed to remap auth stub %#x: %w", stub, err)
		}
		offset, err := f.GetOffset(newStub)
		if err != nil || offset+authStubSize > uint64(len(exportData)) {
			return fmt.Errorf("auth stub %#x is not in the exported file", stub)
		}
		slot, ok := decodeAuthStub(stub, exportData[offset:offset+authStubSize])
		if !ok {
			return fmt.Errorf("auth stub at %#x is not adrp/add/ldr/braa through x17: % x",
				stub, exportData[offset:offset+authStubSize])
		}
		newSlot, err := segMap.RemapAddress(slot)
		if err != nil {
			return fmt.Errorf("auth stub at %#x loads %#x, which is not in the exported image: %w",
				stub, slot, err)
		}
		putAuthStub(exportData[offset:], newStub, newSlot)
	}
	return nil
}

// putAuthStub writes the stub at address stub that loads slot and branches to
// it: adrp x17, slot@PAGE; add x17, x17, slot@PAGEOFF; ldr x16, [x17];
// braa x16, x17.
func putAuthStub(dst []byte, stub, slot uint64) {
	deltaPages := int64(slot>>12) - int64(stub>>12)
	immlo := uint32(deltaPages&0x3) << 29
	immhi := uint32((deltaPages>>2)&0x7ffff) << 5
	binary.LittleEndian.PutUint32(dst[0:], 0x90000011|immlo|immhi)
	binary.LittleEndian.PutUint32(dst[4:], 0x91000231|uint32(slot&0xfff)<<10)
	binary.LittleEndian.PutUint32(dst[8:], 0xF9400230)
	binary.LittleEndian.PutUint32(dst[12:], 0xD71F0A11)
}

// decodeAuthStub returns the GOT slot loaded by the stub at address stub, or
// false if the words are not the form putAuthStub writes.
func decodeAuthStub(stub uint64, words []byte) (uint64, bool) {
	if len(words) < authStubSize {
		return 0, false
	}
	adrp := binary.LittleEndian.Uint32(words[0:])
	add := binary.LittleEndian.Uint32(words[4:])
	if adrp&0x9F00001F != 0x90000011 || add&0xFFC003FF != 0x91000231 ||
		binary.LittleEndian.Uint32(words[8:]) != 0xF9400230 ||
		binary.LittleEndian.Uint32(words[12:]) != 0xD71F0A11 {
		return 0, false
	}
	pages := int64(adrp>>5&0x7ffff)<<2 | int64(adrp>>29&0x3)
	pages = pages << 43 >> 43 // sign-extend the 21-bit page delta
	page := uint64(int64(stub&^0xfff) + pages<<12)
	return page + uint64(add>>10&0xfff), true
}

// authStubSlots maps each auth stub of the exported image to the GOT slot it
// loads. Call it after writeAuthStubs or repointAuthStubs: generated and kept
// stubs then share one form and exported addresses.
func (f *File) authStubSlots(exportData []byte) (map[uint64]uint64, error) {
	stubs := f.Section("__TEXT_EXEC", "__auth_stubs")
	if stubs == nil || stubs.Size == 0 {
		return nil, nil
	}
	offset, err := f.GetOffset(stubs.Addr)
	fileSize := uint64(len(exportData))
	if err != nil || offset > fileSize || stubs.Size > fileSize-offset {
		return nil, fmt.Errorf("auth stubs at %#x are not in the exported file", stubs.Addr)
	}
	slots := make(map[uint64]uint64, int(stubs.Size)/authStubSize)
	for i := uint64(0); i+authStubSize <= stubs.Size; i += authStubSize {
		slot, ok := decodeAuthStub(stubs.Addr+i, exportData[offset+i:])
		if !ok {
			return nil, fmt.Errorf("exported auth stub at %#x is not adrp/add/ldr/braa through x17",
				stubs.Addr+i)
		}
		slots[stubs.Addr+i] = slot
	}
	return slots, nil
}

// orderLoadsLikeLinker places the generated load commands where ld64 emits
// them: LC_DYLD_CHAINED_FIXUPS right after the segments and
// LC_SEGMENT_SPLIT_INFO right before LC_FUNCTION_STARTS. The order of the
// other commands is kept. kmutil copies the kernel's load commands in order,
// so this matters for reproducing a kernel collection.
func orderLoadsLikeLinker(loads []Load) []Load {
	var chained, split Load
	rest := make([]Load, 0, len(loads))
	for _, load := range loads {
		switch load.Command() {
		case types.LC_DYLD_CHAINED_FIXUPS:
			chained = load
		case types.LC_SEGMENT_SPLIT_INFO:
			split = load
		default:
			rest = append(rest, load)
		}
	}
	ordered := make([]Load, 0, len(loads))
	lastSegment := -1
	for i, load := range rest {
		if load.Command() == types.LC_SEGMENT_64 || load.Command() == types.LC_SEGMENT {
			lastSegment = i
		}
	}
	for i, load := range rest {
		if split != nil && load.Command() == types.LC_FUNCTION_STARTS {
			ordered = append(ordered, split)
			split = nil
		}
		ordered = append(ordered, load)
		if chained != nil && i == lastSegment {
			ordered = append(ordered, chained)
			chained = nil
		}
	}
	if chained != nil {
		ordered = append(ordered, chained)
	}
	if split != nil {
		ordered = append(ordered, split)
	}
	return ordered
}

func addSplitSegmentInfoLoad(loads []Load) []Load {
	splitInfo := &SplitInfo{
		Version: types.DYLD_CACHE_ADJ_V2_FORMAT,
		SegmentSplitInfoCmd: types.SegmentSplitInfoCmd{
			LoadCmd: types.LC_SEGMENT_SPLIT_INFO,
			Len:     uint32(binary.Size(types.SegmentSplitInfoCmd{})),
			Offset:  0,
			Size:    0,
		},
	}

	return append(removeLoad(loads, splitInfo.Command()), splitInfo)
}

func removeLoad(loads []Load, cmd types.LoadCmd) []Load {
	for i, load := range loads {
		if load.Command() == cmd {
			return append(loads[:i], loads[i+1:]...)
		}
	}
	return loads
}

func addDyldChainedFixupsLoad(loads []Load) []Load {
	fixups := &DyldChainedFixups{LinkEditData: LinkEditData{
		LinkEditDataCmd: types.LinkEditDataCmd{
			LoadCmd: types.LC_DYLD_CHAINED_FIXUPS,
			Len:     uint32(binary.Size(types.LinkEditDataCmd{})),
		},
	}}

	return append(removeLoad(loads, fixups.Command()), fixups)
}

type chainedFixupAuth struct {
	diversity uint16
	addrDiv   uint64
	key       uint64
}

// indirectPointerSymbol returns the symbol named by an indirect pointer slot.
// This is stronger evidence than a target-address lookup when several symbols
// were folded to the same address while building the kernelcache.
func (f *File) indirectPointerSymbol(address uint64) (Symbol, bool) {
	if f.Symtab == nil || f.Dysymtab == nil {
		return Symbol{}, false
	}
	section := f.FindSectionForVMAddr(address)
	if section == nil || (!section.Flags.IsNonLazySymbolPointers() && !section.Flags.IsLazySymbolPointers()) {
		return Symbol{}, false
	}
	entry := section.Reserved1 + uint32((address-section.Addr)/f.pointerSize())
	if entry >= uint32(len(f.Dysymtab.IndirectSyms)) {
		return Symbol{}, false
	}
	symbolIndex := f.Dysymtab.IndirectSyms[entry]
	if symbolIndex&types.INDIRECT_SYMBOL_LOCAL != 0 || symbolIndex >= uint32(len(f.Symtab.Syms)) {
		return Symbol{}, false
	}
	return f.Symtab.Syms[symbolIndex], true
}

// authenticatedSymbol identifies the import behind an authenticated pointer.
// The discriminator normally identifies a method name, while preferredOwner
// resolves address aliases to the class whose vtable contains the pointer.
func authenticatedSymbol(symbols []Symbol, diversity uint16, target uint64, preferredOwner string) (Symbol, bool) {
	if diversity == 0 {
		return Symbol{}, false
	}
	// An inherited vtable slot keeps the base declaration's discriminator even
	// when a derived override is selected. In that case the derived symbol's own
	// name does not hash to the slot discriminator, but its address and owner do.
	if preferredOwner != "" {
		for _, symbol := range symbols {
			if symbol.Value == target && itaniumSymbolOwner(symbol.Name) == preferredOwner {
				return symbol, true
			}
		}
	}
	var matches []Symbol
	for _, symbol := range symbols {
		// Mach-O adds an underscore to the Itanium mangled name used by
		// Clang to derive a virtual function's pointer-auth discriminator.
		if !strings.HasPrefix(symbol.Name, "__Z") || pointerAuthStringDiscriminator(symbol.Name[1:]) != diversity {
			continue
		}
		matches = append(matches, symbol)
	}
	for _, symbol := range matches {
		if symbol.Value == target {
			return symbol, true
		}
	}
	if len(matches) == 1 {
		return matches[0], true
	}
	return Symbol{}, false
}

// ownerAuthenticatedSymbol recovers an unresolved virtual method from the
// enclosing vtable owner. The PAC discriminator selects an exact name when it
// can; an owner with only one unresolved method is also unambiguous because an
// inherited slot can retain the base declaration's discriminator. This matters
// when the kernel collection target address has no surviving defined symbol,
// while the fileset symbol table still preserves the original import name.
func ownerAuthenticatedSymbol(symbols []Symbol, owner string, diversity uint16) (Symbol, bool) {
	if owner == "" || diversity == 0 {
		return Symbol{}, false
	}
	var match Symbol
	var ownerOnly Symbol
	ownerCount := 0
	for _, symbol := range symbols {
		if !symbol.Type.IsUndefinedSym() || itaniumSymbolOwner(symbol.Name) != owner {
			continue
		}
		ownerOnly = symbol
		ownerCount++
		if len(symbol.Name) >= 2 && pointerAuthStringDiscriminator(symbol.Name[1:]) == diversity {
			if match.Name != "" {
				return Symbol{}, false
			}
			match = symbol
		}
	}
	if match.Name != "" {
		return match, true
	}
	// A virtual override can retain its base declaration's discriminator, so
	// the derived method's own mangled name will not necessarily hash to it.
	// If the vtable owner has exactly one unresolved method, owner identity is
	// sufficient to recover that original import without guessing by address.
	return ownerOnly, ownerCount == 1
}

// symbolWithBindAddend resolves a pointer into a nearby imported data symbol.
// Kernel collection fixups contain only the resolved address, while standalone
// Mach-O files preserve references such as symbol+4 as binds with an addend.
func symbolWithBindAddend(symbols []Symbol, target uint64) (Symbol, bool) {
	const maxAddend = uint64(0xff)
	var match Symbol
	bestAddend := maxAddend + 1
	for _, symbol := range symbols {
		if symbol.Value == 0 || symbol.Value > target {
			continue
		}
		addend := target - symbol.Value
		if addend > maxAddend || addend >= bestAddend {
			continue
		}
		match = symbol
		match.bindAddend = int64(addend)
		bestAddend = addend
	}
	return match, bestAddend <= maxAddend
}

// itaniumVtableOwner extracts the qualified C++ type from an Itanium vtable
// symbol, for example "__ZTVN3foo3BarE" becomes "foo::Bar".
func itaniumVtableOwner(name string) string {
	if !strings.HasPrefix(name, "__ZTV") {
		return ""
	}
	name = name[5:]
	name = strings.TrimPrefix(name, "N")
	var components []string
	for len(name) > 0 && name[0] != 'E' {
		length := 0
		index := 0
		for index < len(name) && name[index] >= '0' && name[index] <= '9' {
			length = length*10 + int(name[index]-'0')
			index++
		}
		if index == 0 || length == 0 || index+length > len(name) {
			return ""
		}
		components = append(components, name[index:index+length])
		name = name[index+length:]
	}
	return strings.Join(components, "::")
}

// vtableOwnerAt returns the owner of the vtable atom containing address. Local
// vtable symbols are important during kernelcache recovery because linking can
// fold a derived override and its base implementation to the same address. The
// address and pointer-auth discriminator alone then identify the implementation
// and slot, but not the original symbol name. The enclosing vtable's Itanium
// owner supplies the missing class identity needed to reconstruct that import.
func vtableOwnerAt(symbols []Symbol, address uint64) string {
	var nearest Symbol
	var bestAddress uint64
	for _, symbol := range symbols {
		if symbol.Value > address || (nearest.Name != "" && symbol.Value < bestAddress) {
			continue
		}
		nearest = symbol
		bestAddress = symbol.Value
	}
	return itaniumVtableOwner(nearest.Name)
}

// itaniumMethodSuffix removes the encoded owner from a nested method name. It
// leaves the method and parameter encoding, which is shared by corresponding
// base and derived declarations.
func itaniumMethodSuffix(name string) string {
	owner := itaniumSymbolOwner(name)
	if owner == "" {
		return ""
	}
	components := strings.Split(owner, "::")
	className := components[len(components)-1]
	marker := fmt.Sprintf("%d%s", len(className), className)
	index := strings.LastIndex(name, marker)
	if index < 0 {
		return ""
	}
	return name[index+len(marker):]
}

// ownerAliasSymbol finds an undefined method declared by owner that corresponds
// to model. Such a name can survive in the fileset symbol table even when the
// cache has resolved its pointer to a differently named base-class address.
func ownerAliasSymbol(symbols []Symbol, owner string, model Symbol) (Symbol, bool) {
	if owner == "" {
		return Symbol{}, false
	}
	suffix := itaniumMethodSuffix(model.Name)
	if suffix == "" {
		return Symbol{}, false
	}
	for _, symbol := range symbols {
		if symbol.Type.IsUndefinedSym() && itaniumSymbolOwner(symbol.Name) == owner && itaniumMethodSuffix(symbol.Name) == suffix {
			return symbol, true
		}
	}
	return Symbol{}, false
}

// itaniumSymbolOwner extracts the qualified owning type from an Itanium nested
// method symbol. Owner identity is used only to disambiguate otherwise valid
// symbols; it never substitutes for pointer target or authentication evidence.
func itaniumSymbolOwner(name string) string {
	if !strings.HasPrefix(name, "__ZN") {
		return ""
	}
	// Strip Mach-O's leading underscore, then the Itanium nested-name prefix.
	name = name[4:]
	for len(name) > 0 && strings.ContainsRune("KVRrO", rune(name[0])) {
		name = name[1:]
	}
	var components []string
	for len(name) > 0 && name[0] != 'E' {
		length := 0
		index := 0
		for index < len(name) && name[index] >= '0' && name[index] <= '9' {
			length = length*10 + int(name[index]-'0')
			index++
		}
		if index == 0 || length == 0 || index+length > len(name) {
			break
		}
		components = append(components, name[index:index+length])
		name = name[index+length:]
	}
	if len(components) < 2 {
		return ""
	}
	return strings.Join(components[:len(components)-1], "::")
}

// adjustReferences recovers split-segment references when no original fileset
// symbol table is available for class-owner disambiguation.
func (f *File) adjustReferences(segMap exportSegMap, exportData []byte, symbols []Symbol, references []*types.SplitInfoEntry) (map[uint64]Symbol, map[uint64]uint64, map[uint64]uint64, map[uint64]chainedFixupAuth, error) {
	return f.adjustReferencesWithSourceSymbols(segMap, exportData, symbols, nil, references)
}

// adjustReferencesWithSourceSymbols rewrites cache-relative references for a
// standalone image. symbols contains resolved imports; sourceSymbols is the
// original fileset symbol table and retains local vtable and undefined alias
// names that are not present in the global resolved-symbol map.
func (f *File) adjustReferencesWithSourceSymbols(segMap exportSegMap, exportData []byte, symbols, sourceSymbols []Symbol, references []*types.SplitInfoEntry) (map[uint64]Symbol, map[uint64]uint64, map[uint64]uint64, map[uint64]chainedFixupAuth, error) {
	bindReferences := make(map[uint64]Symbol)
	rebaseReferences := make(map[uint64]uint64)
	handledReferences := make(map[uint64]uint64)
	authReferences := make(map[uint64]chainedFixupAuth)
	externalBranches := make(map[uint64]Symbol)
	adrpTargets := make(map[uint64]*types.SplitInfoEntry)
	type authIdentity struct {
		target    uint64
		diversity uint16
	}
	authAliases := make(map[authIdentity]Symbol)
	ambiguousAuthAliases := make(map[authIdentity]struct{})
	resolvedTargets := make(map[uint64]struct{}, len(symbols))
	for _, symbol := range symbols {
		resolvedTargets[symbol.Value] = struct{}{}
	}
	// Pointer imports retain their undefined symbol names in indirect symbol
	// sections even after the collection resolves their targets. Learn that
	// target-to-name relation before processing branches. This recovers branch
	// names when a name-keyed kernel symbol map was shadowed by another image's
	// definition. Keep only unique identities: aliases such as memcpy/memmove
	// can intentionally share one implementation address.
	pointerTargetSymbols := make(map[uint64]Symbol)
	ambiguousPointerTargets := make(map[uint64]struct{})
	for _, ref := range references {
		if ref.Kind != types.DYLD_CACHE_ADJ_V2_POINTER_64 {
			continue
		}
		newSource, err := segMap.RemapAddress(ref.SourceVmAddr)
		if err != nil {
			continue
		}
		if symbol, ok := f.indirectPointerSymbol(newSource); ok {
			recordUniqueTargetSymbol(pointerTargetSymbols, ambiguousPointerTargets, ref.TargetVmAddr, symbol)
		}
	}
	for _, ref := range references {
		if ref.Kind != types.DYLD_CACHE_ADJ_V2_ARM64_OFF12 || ref.ExtraVmAddr == 0 {
			continue
		}
		current, ok := adrpTargets[ref.ExtraVmAddr]
		if !ok || ref.SourceVmAddr < current.SourceVmAddr {
			adrpTargets[ref.ExtraVmAddr] = ref
		}
	}
	// Learn authenticated import identities from their defining vtable before
	// processing references. Copies of that vtable can live under derived-class
	// owners, and reference order is not stable because cache fixups are grouped
	// through maps by the extractor.
	for _, ref := range references {
		if ref.Kind != types.DYLD_CACHE_ADJ_V2_POINTER_64 {
			continue
		}
		if _, err := segMap.RemapAddress(ref.TargetVmAddr); err == nil {
			continue
		}
		if _, ok := resolvedTargets[ref.TargetVmAddr]; ok {
			continue
		}
		newSourceVmAddr, err := segMap.RemapAddress(ref.SourceVmAddr)
		if err != nil {
			continue
		}
		sourceOffset, err := f.GetOffset(newSourceVmAddr)
		if err != nil || sourceOffset+8 > uint64(len(exportData)) {
			continue
		}
		raw := binary.LittleEndian.Uint64(exportData[sourceOffset:])
		if !fixupchains.DcpArm64eIsAuth(raw) || fixupchains.DcpArm64eIsBind(raw) {
			continue
		}
		auth := fixupchains.DyldChainedPtrArm64eAuthRebase{Pointer: raw}
		owner := vtableOwnerAt(sourceSymbols, ref.SourceVmAddr)
		symbol, ok := ownerAuthenticatedSymbol(sourceSymbols, owner, uint16(auth.Diversity()))
		if ok {
			identity := authIdentity{target: ref.TargetVmAddr, diversity: uint16(auth.Diversity())}
			if _, ambiguous := ambiguousAuthAliases[identity]; ambiguous {
				continue
			}
			if existing, exists := authAliases[identity]; exists && existing.Name != symbol.Name {
				delete(authAliases, identity)
				ambiguousAuthAliases[identity] = struct{}{}
				continue
			}
			authAliases[identity] = symbol
		}
	}
	for _, ref := range references {
		newSourceVmAddr, err := segMap.RemapAddress(ref.SourceVmAddr)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if ref.Kind == types.DYLD_CACHE_ADJ_V2_POINTER_64 {
			sourceOffset, err := f.GetOffset(newSourceVmAddr)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			raw := binary.LittleEndian.Uint64(exportData[sourceOffset:])
			if fixupchains.DcpArm64eIsAuth(raw) {
				auth := fixupchains.DyldChainedPtrArm64eAuthRebase{Pointer: raw}
				authReferences[newSourceVmAddr] = chainedFixupAuth{
					diversity: uint16(auth.Diversity()),
					addrDiv:   auth.AddrDiv(),
					key:       auth.Key(),
				}
			}
		}

		targetVmAddr := ref.TargetVmAddr
		if ref.Kind == types.DYLD_CACHE_ADJ_V2_ARM64_ADRP {
			if exact, ok := adrpTargets[ref.SourceVmAddr]; ok {
				targetVmAddr = exact.TargetVmAddr
			}
		}
		newTargetVmAddr, targetErr := segMap.RemapAddress(targetVmAddr)
		if targetErr != nil && ref.Kind == types.DYLD_CACHE_ADJ_V2_ARM64_ADRP {
			// ADRP encodes a page address. A cache image can start a segment in
			// the middle of that page, leaving the ADRP target just before the
			// segment's VM range. Map that overlapping page to the corresponding
			// page in the recovered image.
			pageStart := targetVmAddr &^ uint64(0xfff)
			pageEnd := pageStart + 0xfff
			for _, info := range segMap {
				if pageStart > info.Old.VirtEnd || pageEnd < info.Old.VirtStart {
					continue
				}
				newTargetVmAddr = info.New.VirtStart &^ uint64(0xfff)
				targetErr = nil
				break
			}
		}
		if targetErr == nil {
			// A weak definition can resolve back into the same image while the
			// collection is built. The standalone image must still call it through
			// its weak-coalescing stub so a later collection build can choose the
			// prevailing definition again.
			if ref.Kind == types.DYLD_CACHE_ADJ_V2_ARM64_BR26 {
				if sym, ok := pointerTargetSymbols[targetVmAddr]; ok && sym.Desc.IsWeakDefintion() {
					externalBranches[newSourceVmAddr] = sym
					continue
				}
			}
			preserveOff12 := false
			if ref.Kind == types.DYLD_CACHE_ADJ_V2_ARM64_OFF12 && ref.ExtraVmAddr != 0 {
				if adrpTarget, ok := adrpTargets[ref.ExtraVmAddr]; ok {
					if mappedADRP, err := segMap.RemapAddress(adrpTarget.TargetVmAddr); err == nil {
						// All consumers of one ADRP addressed the same 4KB page in
						// the standalone image. Kernel collection packing can move
						// coalesced storage within a segment without leaving enough
						// information to linearly remap every individual OFF12 target.
						// If this target maps to a different page than the page chosen
						// for its ADRP, retain the encoded offset. Rewriting it would
						// make the pair internally inconsistent and change behavior.
						preserveOff12 = mappedADRP&^uint64(0xfff) != newTargetVmAddr&^uint64(0xfff)
					}
				}
			}
			sourceOffset, err := f.GetOffset(newSourceVmAddr)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			targetOffset, err := f.GetOffset(newTargetVmAddr)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			switch ref.Kind {
			case types.DYLD_CACHE_ADJ_V2_POINTER_64:
				// A reference to a weak definition remains a dynamic weak-lookup
				// bind even when the cache resolved it back into this image. Keep
				// the indirect symbol so standalone loading can coalesce it again.
				if sym, ok := f.indirectPointerSymbol(newSourceVmAddr); ok && sym.Desc.IsWeakDefintion() {
					bindReferences[newSourceVmAddr] = sym
				} else {
					rebaseReferences[newSourceVmAddr] = newTargetVmAddr
				}
			case types.DYLD_CACHE_ADJ_V2_DELTA_32:
				handledReferences[newSourceVmAddr] = newTargetVmAddr
				// Adjust like the collection builder: by how far the target
				// moved relative to the source. The anchor of a delta is not
				// always the delta itself (e.g. an eh_frame CIE pointer counts
				// backwards, __copyio_vectors entries are relative to the table).
				adjust := (int64(newTargetVmAddr) - int64(targetVmAddr)) - (int64(newSourceVmAddr) - int64(ref.SourceVmAddr))
				value := int32(binary.LittleEndian.Uint32(exportData[sourceOffset:]))
				binary.LittleEndian.PutUint32(exportData[sourceOffset:], uint32(int64(value)+adjust))
			case types.DYLD_CACHE_ADJ_V2_DELTA_64:
				handledReferences[newSourceVmAddr] = newTargetVmAddr
				adjust := (int64(newTargetVmAddr) - int64(targetVmAddr)) - (int64(newSourceVmAddr) - int64(ref.SourceVmAddr))
				value := int64(binary.LittleEndian.Uint64(exportData[sourceOffset:]))
				binary.LittleEndian.PutUint64(exportData[sourceOffset:], uint64(value+adjust))
			case types.DYLD_CACHE_ADJ_V2_IMAGE_OFF_32:
				handledReferences[newSourceVmAddr] = newTargetVmAddr
				// Offset of the target from the mach_header.
				binary.LittleEndian.PutUint32(exportData[sourceOffset:], uint32(newTargetVmAddr-f.GetBaseAddress()))
			case types.DYLD_CACHE_ADJ_V2_ARM64_BR26:
				handledReferences[newSourceVmAddr] = newTargetVmAddr

				instruction := binary.LittleEndian.Uint32(exportData[sourceOffset:])
				var delta int64 = int64(targetOffset - sourceOffset)
				instruction = (instruction & 0xFC000000) | uint32((delta>>2)&0x03FFFFFF)

				var buf bytes.Buffer
				if err := binary.Write(&buf, binary.LittleEndian, instruction); err != nil {
					return nil, nil, nil, nil, err
				}
				copy(exportData[sourceOffset:], buf.Bytes())
			case types.DYLD_CACHE_ADJ_V2_ARM64_ADRP:
				handledReferences[newSourceVmAddr] = newTargetVmAddr

				pageMask := ^uint64(0xFFF)
				srcPage := newSourceVmAddr & pageMask
				dstPage := newTargetVmAddr & pageMask

				deltaPages := int64(dstPage>>12) - int64(srcPage>>12)
				immlo := uint32(deltaPages&0x3) << 29
				immhi := uint32((deltaPages>>2)&0x7ffff) << 5
				// Keep the opcode and destination register from the original
				// instruction. Only ADRP's immediate fields encode the target.
				adrpInstruction := binary.LittleEndian.Uint32(exportData[sourceOffset:])
				adrpInstruction = (adrpInstruction &^ 0x60FFFFE0) | immlo | immhi
				var buf bytes.Buffer
				if err := binary.Write(&buf, binary.LittleEndian, adrpInstruction); err != nil {
					return nil, nil, nil, nil, err
				}
				copy(exportData[sourceOffset:], buf.Bytes())
			case types.DYLD_CACHE_ADJ_V2_ARM64_OFF12:
				handledReferences[newSourceVmAddr] = newTargetVmAddr
				if preserveOff12 {
					continue
				}

				var instruction uint32 = binary.LittleEndian.Uint32(exportData[sourceOffset:])
				newPageOffset := newTargetVmAddr & 0xFFF
				newInstruction := instruction

				if (instruction & 0x3B000000) == 0x39000000 {
					// LDR/STR imm12
					var newAddend uint32
					switch instruction & 0xC0000000 {
					case 0x00000000:
						if (instruction & 0x04800000) == 0x04800000 {
							newAddend = uint32(newPageOffset) / 16
						} else {
							newAddend = uint32(newPageOffset)
						}
					case 0x40000000:
						newAddend = uint32(newPageOffset) / 2
					case 0x80000000:
						newAddend = uint32(newPageOffset) / 4
					case 0xC0000000:
						newAddend = uint32(newPageOffset) / 8
					}
					newInstruction = (instruction & 0xFFC003FF) | (newAddend << 10)
				} else if (instruction & 0xFFC00000) == 0x91000000 {
					// ADD imm12
					newInstruction = (instruction & 0xFFC003FF) | (uint32(newPageOffset) << 10)
				}

				var buf bytes.Buffer
				if err := binary.Write(&buf, binary.LittleEndian, newInstruction); err != nil {
					return nil, nil, nil, nil, err
				}
				copy(exportData[sourceOffset:], buf.Bytes())
			default:
				return nil, nil, nil, nil, fmt.Errorf("SplitInfoType not implemented")
			}
		} else {
			// External Reference
			sym, found := f.indirectPointerSymbol(newSourceVmAddr)
			if !found {
				symIndex := slices.IndexFunc(symbols, func(sym Symbol) bool { return sym.Value == targetVmAddr })
				if symIndex >= 0 {
					sym = symbols[symIndex]
					found = true
				}
			}
			if !found {
				if _, ambiguous := ambiguousPointerTargets[targetVmAddr]; !ambiguous {
					sym, found = pointerTargetSymbols[targetVmAddr]
				}
			}
			_, isAuth := authReferences[newSourceVmAddr]
			if !found && !isAuth && !f.exportAddressOnlyBinds &&
				ref.Kind == types.DYLD_CACHE_ADJ_V2_POINTER_64 {
				sym, found = symbolWithBindAddend(symbols, targetVmAddr)
			}
			if ref.Kind == types.DYLD_CACHE_ADJ_V2_POINTER_64 && !f.exportAddressOnlyBinds {
				if auth, ok := authReferences[newSourceVmAddr]; ok {
					owner := vtableOwnerAt(sourceSymbols, ref.SourceVmAddr)
					if found {
						if alias, aliasFound := ownerAliasSymbol(sourceSymbols, owner, sym); aliasFound {
							sym = alias
						}
					}
					if authSym, authFound := authenticatedSymbol(symbols, auth.diversity, targetVmAddr, owner); authFound &&
						((owner != "" && itaniumSymbolOwner(authSym.Name) == owner) || !found ||
							(itaniumSymbolOwner(authSym.Name) != "" && itaniumSymbolOwner(authSym.Name) == itaniumSymbolOwner(sym.Name))) {
						sym, found = authSym, true
					}
					if alias, aliasFound := authAliases[authIdentity{target: targetVmAddr, diversity: auth.diversity}]; aliasFound {
						sym, found = alias, true
					}
				}
			}
			if !found {
				// Some kernelcache targets have no exported symbol.  They cannot
				// be represented as a chained bind (which requires an import
				// name), but leaving the recovered bytes intact is preferable to
				// rejecting the whole KEXT export.
				handledReferences[newSourceVmAddr] = targetVmAddr
				continue
			}

			// Chained fixups encode pointer-sized data references only.
			// Other split-info kinds address instructions or smaller values,
			// so adding them to the ARM64e pointer chain would overwrite
			// adjacent data (and can place a chain entry on a 4-byte offset).
			if ref.Kind == types.DYLD_CACHE_ADJ_V2_POINTER_64 {
				bindReferences[newSourceVmAddr] = sym
			} else if ref.Kind == types.DYLD_CACHE_ADJ_V2_ARM64_BR26 {
				externalBranches[newSourceVmAddr] = sym
			} else {
				handledReferences[newSourceVmAddr] = targetVmAddr
			}
		}
	}

	// The cache resolves cross-image calls directly. Standalone KEXTs route
	// them through auth stubs, whose GOT slots are binds. Reconnect each
	// external BL/B to the stub of a slot bound to its target after all pointer
	// binds have been collected (reference order is not stable).
	stubSlots, err := f.authStubSlots(exportData)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if len(externalBranches) > 0 && len(stubSlots) > 0 {
		stubForSlot := make(map[uint64]uint64, len(stubSlots))
		for stub, slot := range stubSlots {
			stubForSlot[slot] = stub
		}
		// Several slots can bind the same name (aliases share a synthesized
		// name in stripped images); use the lowest one so output is stable.
		slotForName := make(map[string]uint64)
		for gotAddr, gotSym := range bindReferences {
			if _, ok := stubForSlot[gotAddr]; !ok {
				continue
			}
			if current, ok := slotForName[gotSym.Name]; !ok || gotAddr < current {
				slotForName[gotSym.Name] = gotAddr
			}
		}
		for branchAddr, branchSym := range externalBranches {
			gotAddr, ok := slotForName[branchSym.Name]
			if !ok {
				continue
			}
			stubAddr := stubForSlot[gotAddr]
			sourceOffset, err := f.GetOffset(branchAddr)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			instruction := binary.LittleEndian.Uint32(exportData[sourceOffset:])
			delta := int64(stubAddr) - int64(branchAddr)
			instruction = (instruction & 0xFC000000) | uint32((delta>>2)&0x03FFFFFF)
			binary.LittleEndian.PutUint32(exportData[sourceOffset:], instruction)
			handledReferences[branchAddr] = stubAddr
		}
	}
	return bindReferences, rebaseReferences, handledReferences, authReferences, nil
}

func recordUniqueTargetSymbol(symbols map[uint64]Symbol, ambiguous map[uint64]struct{}, target uint64, symbol Symbol) {
	if _, alreadyAmbiguous := ambiguous[target]; alreadyAmbiguous {
		return
	}
	if existing, ok := symbols[target]; ok && existing.Name != symbol.Name {
		delete(symbols, target)
		ambiguous[target] = struct{}{}
		return
	}
	symbols[target] = symbol
}

func (f *File) optimizeObjC(segMap exportSegMap) error {

	// classes, err := f.GetObjCClasses()
	// if err != nil {
	// 	if errors.Is(err, ErrObjcSectionNotFound) {
	// 		return nil
	// 	}
	// 	return err
	// }

	// for _, class := range classes {
	// 	if _, err := f.GetOffset(class.ClassPtr); err != nil {
	// 		fmt.Println(class)
	// 	} else {
	// 		fmt.Println("WRITE TO LINKEDIT")
	// 	}
	// }

	return nil // TODO: impliment this
}

func (f *File) optimizeLinkedit(exportData []byte, segMap exportSegMap, locals []Symbol, references []*types.SplitInfoEntry, binds map[uint64]Symbol, rebases, others map[uint64]uint64, auths map[uint64]chainedFixupAuth, functionStarts []uint64, pack bool) ([]byte, error) {
	linkedit := f.Segment("__LINKEDIT")
	if linkedit == nil {
		return nil, fmt.Errorf("unable to find __LINKEDIT segment")
	}

	var lebuf bytes.Buffer
	storeLinkeditStructure := func(structure []byte, loadCmd types.LoadCmd) error {
		if len(structure) == 0 {
			return nil
		}

		if _, err := lebuf.Write(structure); err != nil {
			return fmt.Errorf("failed to write %s data: %v", loadCmd.String(), err)
		}
		if pad := pointerAlignPad(lebuf.Len(), f.pointerSize()); pad > 0 {
			if _, err := lebuf.Write(make([]byte, pad)); err != nil {
				return fmt.Errorf("failed to write %s padding: %v", loadCmd.String(), err)
			}
		}
		return nil
	}
	// storeNthLinkeditLoad rewrites the nth load command of load's type, or
	// every one of them when nth is negative.
	storeNthLinkeditLoad := func(load Load, nth int) error {
		if load == nil {
			return nil
		}
		seen := 0

		// Update Load Command. We require the load Len not to change!
		offset := uint32(types.FileHeaderSize32)
		if f.Magic == types.Magic64 {
			offset = types.FileHeaderSize64
		}
		for i := uint32(0); i < f.NCommands; i++ {
			// Each load command begins with uint32 command and length.
			cmd := types.LoadCmd(f.ByteOrder.Uint32(exportData[offset:]))
			sz := f.ByteOrder.Uint32(exportData[offset+4:])
			if cmd != load.Command() {
				offset += sz
				continue
			}
			if cmd == types.LC_SEGMENT || cmd == types.LC_SEGMENT_64 {
				headerSize := uint32(binary.Size(types.Segment32{}))
				if cmd == types.LC_SEGMENT_64 {
					headerSize = uint32(binary.Size(types.Segment64{}))
				}
				if sz < headerSize {
					return fmt.Errorf("invalid %s size %d", cmd, sz)
				}
				// Keep the command's existing section records intact. Only the
				// segment header changes after rebuilding __LINKEDIT.
				segment := load.(*Segment)
				name := string(bytes.TrimRight(exportData[offset+8:offset+24], "\x00"))
				if name != segment.Name {
					offset += sz
					continue
				}
				if cmd == types.LC_SEGMENT_64 {
					f.ByteOrder.PutUint64(exportData[offset+24:], segment.Addr)
					f.ByteOrder.PutUint64(exportData[offset+32:], segment.Memsz)
					f.ByteOrder.PutUint64(exportData[offset+40:], segment.Offset)
					f.ByteOrder.PutUint64(exportData[offset+48:], segment.Filesz)
				} else {
					if max(segment.Addr, segment.Memsz, segment.Offset, segment.Filesz) >
						uint64(^uint32(0)) {
						return fmt.Errorf("segment %s exceeds 32-bit Mach-O limits", segment.Name)
					}
					f.ByteOrder.PutUint32(exportData[offset+24:], uint32(segment.Addr))
					f.ByteOrder.PutUint32(exportData[offset+28:], uint32(segment.Memsz))
					f.ByteOrder.PutUint32(exportData[offset+32:], uint32(segment.Offset))
					f.ByteOrder.PutUint32(exportData[offset+36:], uint32(segment.Filesz))
				}
				offset += sz
				continue
			}

			wanted := nth < 0 || seen == nth
			seen++
			if !wanted {
				offset += sz
				continue
			}

			var buf bytes.Buffer
			load.Write(&buf, f.ByteOrder)
			loadData := buf.Bytes()

			if sz != uint32(len(loadData)) {
				return fmt.Errorf("Load size has changed: %s", load.Command().String())
			}
			copy(exportData[offset:], loadData)
			offset += sz
		}

		return nil
	}
	storeLinkeditLoad := func(load Load) error { return storeNthLinkeditLoad(load, -1) }
	storeOptionalLinkeditStructure := func(data []byte, load Load) error {
		if load == nil {
			return nil
		}
		if err := storeLinkeditStructure(data, load.Command()); err != nil {
			return err
		}
		return storeLinkeditLoad(load)
	}

	if pack {
		buf, load, pages, importOrdinal, err := f.createChainedFixups(uint32(linkedit.Offset)+uint32(lebuf.Len()), segMap, binds, rebases, others, auths)
		if err != nil {
			return nil, err
		}
		if err := storeOptionalLinkeditStructure(buf, load); err != nil {
			return nil, err
		}
		exportData, err = f.overwriteFixupEntries(exportData, pages, importOrdinal)
		if err != nil {
			return nil, err
		}
	}

	buf, load, exports, err := f.createExportsTree(uint32(linkedit.Offset) + uint32(lebuf.Len()))
	if err != nil {
		return nil, err
	}
	if err := storeOptionalLinkeditStructure(buf, load); err != nil {
		return nil, err
	}

	buf, load, err = f.createDataInCode(uint32(linkedit.Offset) + uint32(lebuf.Len()))
	if err != nil {
		return nil, err
	}
	if err := storeOptionalLinkeditStructure(buf, load); err != nil {
		return nil, err
	}

	if pack {
		splitRefs, err := f.finalSplitInfoReferences(exportData, segMap, references, binds, rebases, others, auths)
		if err != nil {
			return nil, err
		}
		buf, load, err = f.createSegmentSplitInfo(uint32(linkedit.Offset)+uint32(lebuf.Len()), splitRefs)
		if err != nil {
			return nil, err
		}
		if err := storeOptionalLinkeditStructure(buf, load); err != nil {
			return nil, err
		}
	}

	// TODO: LC_DYLIB_CODE_SIGN_DRS
	// createCodeSignDrs()
	// storeLinkeditStructure(buf, load)

	// TODO: LC_LINKER_OPTIMIZATION_HINT
	// createLinkerOptimizationHints()
	// storeLinkeditStructure(buf, load)

	buf, load, err = f.createFunctionStarts(uint32(linkedit.Offset)+uint32(lebuf.Len()), functionStarts)
	if err != nil {
		return nil, err
	}
	if err := storeOptionalLinkeditStructure(buf, load); err != nil {
		return nil, err
	}

	buf, load, err = f.createFunctionVariants(uint32(linkedit.Offset) + uint32(lebuf.Len()))
	if err != nil {
		return nil, err
	}
	if err := storeOptionalLinkeditStructure(buf, load); err != nil {
		return nil, err
	}

	buf, load, err = f.createFunctionVariantFixups(uint32(linkedit.Offset) + uint32(lebuf.Len()))
	if err != nil {
		return nil, err
	}
	if err := storeOptionalLinkeditStructure(buf, load); err != nil {
		return nil, err
	}

	// An image can carry several LC_LAZY_LOAD_DYLIB_INFO commands, each with
	// its own payload.
	for i, lazy := range f.LazyLoadDylibInfos() {
		end := uint64(lazy.Offset) + uint64(lazy.Size)
		if end > uint64(len(exportData)) {
			return nil, fmt.Errorf("%s data at %#x (%#x bytes) is past the end of the image (%#x)",
				lazy.Command(), lazy.Offset, lazy.Size, len(exportData))
		}
		dat := exportData[lazy.Offset:end]
		if pack {
			if dat, err = remapLazyLoadImageOffsets(dat, segMap, f.ByteOrder); err != nil {
				return nil, err
			}
		}
		lazy.Offset = uint32(linkedit.Offset) + uint32(lebuf.Len())
		if err := storeLinkeditStructure(dat, lazy.Command()); err != nil {
			return nil, err
		}
		if err := storeNthLinkeditLoad(lazy, i); err != nil {
			return nil, err
		}
	}

	buf, load, err = f.createDyldInfo(uint32(linkedit.Offset) + uint32(lebuf.Len()))
	if err != nil {
		return nil, err
	}
	if err := storeOptionalLinkeditStructure(buf, load); err != nil {
		return nil, err
	}

	// TODO: LC_CODE_SIGNATURE
	// createCodeSignature()
	// storeLinkeditStructure(buf, load)

	symtabOffset := uint32(linkedit.Offset) + uint32(lebuf.Len())
	symbolMap := segMap
	if !pack {
		// Segments keep their addresses, so symbol values stay as they are,
		// including ones outside every segment (e.g. tagged values in SEP
		// libraries).
		symbolMap = nil
	}
	nLocalSyms, nExtdefSyms, nUndefSyms, symtabBuf, stringPoolBuf, symIndexMap, err :=
		f.createSymtabWithIndexMap(symtabOffset, symbolMap, locals, exports)
	if err != nil {
		return nil, err
	}
	if err := storeLinkeditStructure(symtabBuf, types.LC_SYMTAB); err != nil {
		return nil, err
	}

	indirectSymtabOffset := uint32(linkedit.Offset) + uint32(lebuf.Len())
	var stubSlots map[uint64]uint64
	if pack {
		if stubSlots, err = f.authStubSlots(exportData); err != nil {
			return nil, err
		}
	}
	indirectSymtabBuf, err := f.createIndirectSymtab(symIndexMap,
		f.indirectSymbolFromBinds(symtabBuf, stringPoolBuf, binds, stubSlots))
	if err != nil {
		return nil, err
	}
	if err := storeLinkeditStructure(indirectSymtabBuf, types.LC_DYSYMTAB); err != nil {
		return nil, err
	}

	stringPoolOffset := uint32(linkedit.Offset) + uint32(lebuf.Len())
	if err := storeLinkeditStructure(stringPoolBuf, types.LC_SYMTAB); err != nil {
		return nil, err
	}

	symtabLoad, dysymtabLoad := f.createSymtabLoads(symtabOffset, indirectSymtabOffset, stringPoolOffset, uint32(len(stringPoolBuf)), nLocalSyms, nExtdefSyms, nUndefSyms)
	if err := storeLinkeditLoad(symtabLoad); err != nil {
		return nil, err
	}
	if err := storeLinkeditLoad(dysymtabLoad); err != nil {
		return nil, err
	}

	linkedit.Filesz = uint64(lebuf.Len())
	linkedit.Memsz = pageAlign(linkedit.Filesz, f.pageSize())
	if err := storeLinkeditLoad(linkedit); err != nil {
		return nil, err
	}

	leData := lebuf.Bytes()
	copied := copy(exportData[linkedit.Offset:], leData)
	if copied < len(leData) {
		exportData = append(exportData, leData[copied:]...)
	}
	// createExportFile copied the original cache-backed __LINKEDIT before it
	// was rebuilt.  Do not retain that obsolete tail after the new segment.
	endOfLinkedit := uint64(linkedit.Offset) + linkedit.Filesz
	if uint64(len(exportData)) > endOfLinkedit {
		exportData = exportData[:endOfLinkedit]
	}

	return exportData, nil
}

// remapLazyLoadImageOffsets returns a copy of an LC_LAZY_LOAD_DYLIB_INFO
// payload whose flagImageOffset and chainStartImageOffset follow the image's
// segments to their packed addresses. Both are relative to __TEXT, the base
// File.GetBaseAddress reports.
func remapLazyLoadImageOffsets(
	payload []byte, segMap exportSegMap, bo binary.ByteOrder,
) ([]byte, error) {
	text, ok := segMap.Lookup("__TEXT")
	if !ok {
		return nil, fmt.Errorf("cannot remap lazy load dylib info of an image without __TEXT")
	}
	if len(payload) < lazyLoadDylibHeaderSize {
		return nil, fmt.Errorf("lazy load dylib info payload too small: %d bytes (need >= %d)",
			len(payload), lazyLoadDylibHeaderSize)
	}
	out := bytes.Clone(payload)
	for _, field := range []int{lazyLoadDylibFlagImageOffset, lazyLoadDylibChainStartOffset} {
		offset := bo.Uint32(out[field:])
		addr, err := segMap.RemapAddress(text.Old.VirtStart + uint64(offset))
		if err != nil {
			return nil, fmt.Errorf("failed to remap lazy load dylib info image offset %#x: %w",
				offset, err)
		}
		relative := addr - text.New.VirtStart
		if addr < text.New.VirtStart || relative > math.MaxUint32 {
			return nil, fmt.Errorf("lazy load dylib info image offset %#x leaves the image", offset)
		}
		bo.PutUint32(out[field:], uint32(relative))
	}
	return out, nil
}

func (f *File) createChainedFixups(offset uint32, segMap exportSegMap, binds map[uint64]Symbol, rebases, others map[uint64]uint64, auths map[uint64]chainedFixupAuth) ([]byte, Load, map[[2]int][]fixupchains.Fixup, map[string]uint32, error) {
	fixups := f.sortFixups(binds, rebases, auths)

	// Undefined symbols marked N_WEAK_REF may be missing when the collection
	// is linked; their imports must keep the weak-import bit.
	weakRefs := make(map[string]bool)
	if f.Symtab != nil {
		for _, sym := range f.Symtab.Syms {
			if sym.Type.IsUndefinedSym() && sym.Desc.IsWeakReferenced() {
				weakRefs[sym.Name] = true
			}
		}
	}
	imports, importOrdinal := assignOrdinals(f.orderFixupsForImports(fixups, segMap), binds, weakRefs)
	format, strings, importBytes, err := createStringPool(imports)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("Failed to create string pool: %w", err)
	}

	pages, err := f.groupFixupsByPage(fixups)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("Failed to group fixups: %w", err)
	}

	starts, err := f.createStartsInSegmentStructure(pages)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	data := createChainedFixupsStructure(starts, importBytes, len(imports), strings, format)

	fixupsLoad := &DyldChainedFixups{LinkEditData{
		LinkEditDataCmd: types.LinkEditDataCmd{
			LoadCmd: types.LC_DYLD_CHAINED_FIXUPS,
			Len:     uint32(binary.Size(types.LinkEditDataCmd{})),
			Offset:  offset,
			Size:    uint32(len(data)),
		},
	}}
	return data, fixupsLoad, pages, importOrdinal, nil
}

func (f *File) sortFixups(binds map[uint64]Symbol, rebases map[uint64]uint64, auths map[uint64]chainedFixupAuth) []fixupchains.Fixup {
	fixups := make([]fixupchains.Fixup, 0)
	for addr, sym := range binds {
		if auth, ok := auths[addr]; ok {
			fixups = append(fixups, fixupchains.NewDyldChainedPtrArm64eAuthBind(addr, 0, auth.diversity, auth.addrDiv, auth.key, 0, sym.Name))
		} else {
			bind, err := fixupchains.NewDyldChainedPtrArm64eBind(addr, 0, sym.bindAddend, 0, sym.Name)
			if err == nil {
				fixups = append(fixups, bind)
			}
		}
	}
	// DYLD_CHAINED_PTR_ARM64E_KERNEL rebase targets are offsets from the
	// mach_header, not VM addresses. KEXTs are exported at address zero, where
	// both coincide, but the kernel keeps its link address.
	base := f.GetBaseAddress()
	for addr, target := range rebases {
		target -= base
		if auth, ok := auths[addr]; ok {
			fixups = append(fixups, fixupchains.NewDyldChainedPtrArm64eAuthRebase(addr, target, auth.diversity, auth.addrDiv, auth.key, 0))
		} else {
			fixups = append(fixups, fixupchains.DyldChainedPtrArm64eRebase{Fixup: addr, Pointer: target})
		}
	}
	sort.Slice(fixups, func(i, j int) bool {
		return fixups[i].Offset() < fixups[j].Offset()
	})
	return fixups
}

// orderFixupsForImports reproduces ld's import insertion order. Indirect
// pointer sections are visited from low to high addresses. In regular sections,
// atoms are visited from low to high addresses while their relocations are
// linked in reverse address order.
func (f *File) orderFixupsForImports(fixups []fixupchains.Fixup, segMap exportSegMap) []fixupchains.Fixup {
	atomStarts := make(map[*types.Section][]uint64)
	vtableStarts := make(map[*types.Section][]uint64)
	if f.Symtab != nil {
		for _, sym := range f.Symtab.Syms {
			if !sym.Type.IsDefinedInSection() || sym.Value == 0 {
				continue
			}
			address, err := segMap.RemapAddress(sym.Value)
			if err != nil {
				continue
			}
			if section := f.FindSectionForVMAddr(address); section != nil {
				atomStarts[section] = append(atomStarts[section], address)
				if strings.HasPrefix(sym.Name, "__ZTV") {
					vtableStarts[section] = append(vtableStarts[section], address)
				}
			}
		}
	}
	for section, starts := range vtableStarts {
		slices.Sort(starts)
		vtableStarts[section] = slices.Compact(starts)
	}
	// ld emits copied external C++ vtables as anonymous atoms, so their starts
	// are not represented by local symbols. The first two entries are the D1
	// and D0 destructors, authenticated with the stable 0x3771 and 0x56b7
	// discriminators. Recover those boundaries so imports in adjacent external
	// vtables are not all reversed as if they belonged to one large atom.
	for index := 0; index+1 < len(fixups); index++ {
		first, firstOK := fixups[index].(fixupchains.DyldChainedPtrArm64eAuthRebase)
		second, secondOK := fixups[index+1].(fixupchains.DyldChainedPtrArm64eAuthRebase)
		if !firstOK || !secondOK || first.Offset()+8 != second.Offset() ||
			first.Diversity() != 0x3771 || second.Diversity() != 0x56b7 {
			continue
		}
		section := f.FindSectionForVMAddr(first.Offset())
		if section != nil && section == f.FindSectionForVMAddr(second.Offset()) {
			atomStarts[section] = append(atomStarts[section], first.Offset())
		}
	}
	// A linker-created data atom can immediately follow a named vtable without
	// retaining its own symbol. A gap followed by an unauthenticated bind marks
	// that boundary; otherwise its imports would be reversed together with the
	// preceding vtable's relocation list.
	for index := 0; index+1 < len(fixups); index++ {
		current, next := fixups[index], fixups[index+1]
		if next.Offset() <= current.Offset()+8 {
			continue
		}
		if _, ok := current.(fixupchains.DyldChainedPtrArm64eAuthBind); !ok {
			continue
		}
		if _, ok := next.(fixupchains.DyldChainedPtrArm64eBind); !ok {
			continue
		}
		section := f.FindSectionForVMAddr(current.Offset())
		if section == nil || section != f.FindSectionForVMAddr(next.Offset()) {
			continue
		}
		starts := vtableStarts[section]
		preceding := sort.Search(len(starts), func(i int) bool { return starts[i] > current.Offset() })
		if preceding == 0 || (preceding < len(starts) && starts[preceding] <= next.Offset()) {
			continue
		}
		atomStarts[section] = append(atomStarts[section], next.Offset())
	}
	for section, starts := range atomStarts {
		slices.Sort(starts)
		atomStarts[section] = slices.Compact(starts)
	}

	type fixupOrder struct {
		fixup       fixupchains.Fixup
		section     *types.Section
		sectionAddr uint64
		atomAddr    uint64
		indirect    bool
	}
	ordered := make([]fixupOrder, 0, len(fixups))
	for _, fixup := range fixups {
		entry := fixupOrder{fixup: fixup}
		entry.section = f.FindSectionForVMAddr(fixup.Offset())
		if entry.section != nil {
			entry.sectionAddr = entry.section.Addr
			entry.atomAddr = entry.section.Addr
			entry.indirect = entry.section.Flags.IsNonLazySymbolPointers() || entry.section.Flags.IsLazySymbolPointers()
			starts := atomStarts[entry.section]
			if index := sort.Search(len(starts), func(i int) bool { return starts[i] > fixup.Offset() }); index > 0 {
				entry.atomAddr = starts[index-1]
			}
		}
		ordered = append(ordered, entry)
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		left, right := ordered[i], ordered[j]
		if left.sectionAddr != right.sectionAddr {
			return left.sectionAddr < right.sectionAddr
		}
		if left.indirect != right.indirect {
			return left.indirect
		}
		if left.indirect {
			return left.fixup.Offset() < right.fixup.Offset()
		}
		if left.atomAddr != right.atomAddr {
			return left.atomAddr < right.atomAddr
		}
		return left.fixup.Offset() > right.fixup.Offset()
	})

	result := make([]fixupchains.Fixup, len(ordered))
	for index, entry := range ordered {
		result[index] = entry.fixup
	}
	return result
}

func assignOrdinals(fixups []fixupchains.Fixup, binds map[uint64]Symbol, weakRefs map[string]bool) ([]fixupchains.DcfImport, map[string]uint32) {
	weakDefinitions := make(map[string]bool)
	for _, symbol := range binds {
		if symbol.Desc.IsWeakDefintion() {
			weakDefinitions[symbol.Name] = true
		}
	}
	imports := make([]fixupchains.DcfImport, 0)
	importOrdinal := make(map[string]uint32)
	for _, fixup := range fixups {
		var name string
		switch fixup := fixup.(type) {
		case fixupchains.DyldChainedPtrArm64eBind:
			name = fixup.Name()
		case fixupchains.DyldChainedPtrArm64eAuthBind:
			name = fixup.Name()
		default:
			continue
		}
		if _, ok := importOrdinal[name]; ok {
			continue
		}
		importOrdinal[name] = uint32(len(imports))
		// KEXT imports are resolved in the flat namespace.
		var dcImport fixupchains.DyldChainedImport = 0xfe
		if weakDefinitions[name] {
			dcImport = 0xfd // BIND_SPECIAL_DYLIB_WEAK_LOOKUP
		}
		if weakRefs[name] {
			dcImport |= 1 << 8 // weak_import
		}

		imports = append(imports, fixupchains.DcfImport{
			Name:   name,
			Import: dcImport,
		})
	}
	return imports, importOrdinal
}

func createStringPool(imports []fixupchains.DcfImport) (fixupchains.ImportFormat, []byte, []byte, error) {
	var strings []byte
	strings = append(strings, 0)
	nameOffset := make([]uint32, len(imports))

	useAddends := false
	for i, imp := range imports {
		nameOffset[i] = uint32(len(strings))

		strings = append(strings, []byte(imp.Name)...)
		strings = append(strings, 0)

		if imp.Addend() != 0 {
			useAddends = true
		}
	}

	// Imports are 4 bytes each for format 1, 8 bytes each for format 2.
	importEntrySize := 4
	format := fixupchains.DC_IMPORT
	if useAddends {
		importEntrySize = 8
		format = fixupchains.DC_IMPORT_ADDEND
	}

	importBytes := make([]byte, importEntrySize*len(imports))
	for i, imp := range imports {
		if imp.LibOrdinal() < -15 || imp.LibOrdinal() > 240 {
			return 0, nil, nil, fmt.Errorf(
				"library ordinal %d cannot be represented by import format",
				imp.LibOrdinal(),
			)
		}

		// bits:
		//
		//  0..7   lib ordinal
		//     8    weak import
		//  9..31  name offset
		//
		v := uint32(uint8(int8(imp.LibOrdinal())))
		if imp.WeakImport() {
			v |= 1 << 8
		}

		if nameOffset[i] >= 1<<23 {
			return 0, nil, nil, fmt.Errorf("symbol string pool exceeds 23-bit offset")
		}

		v |= nameOffset[i] << 9

		binary.LittleEndian.PutUint32(importBytes[i*importEntrySize:], v)

		if useAddends {
			binary.LittleEndian.PutUint32(
				importBytes[i*importEntrySize+4:],
				uint32(imp.Addend()),
			)
		}
	}
	return format, strings, importBytes, nil
}

func (f *File) groupFixupsByPage(fixups []fixupchains.Fixup) (map[[2]int][]fixupchains.Fixup, error) {
	pages := make(map[[2]int][]fixupchains.Fixup)
	segments := f.Segments()
	for _, fixup := range fixups {
		seg := -1

		for i, s := range segments {
			if s.Addr <= fixup.Offset() && fixup.Offset() < s.Addr+s.Memsz {
				seg = i
				break
			}
		}

		if seg < 0 {
			return nil, fmt.Errorf("fixup at %#x does not belong to a segment", fixup.Offset())
		}

		// Checked here because one fixup sets the size of its segment's page list.
		page := (fixup.Offset() - segments[seg].Addr) / chainedFixupsPageSize
		if err := checkChainedPageCount(page + 1); err != nil {
			return nil, fmt.Errorf("segment %s: %w", segments[seg].Name, err)
		}

		key := [2]int{seg, int(page)}
		pages[key] = append(pages[key], fixup)
	}
	return pages, nil
}

// checkChainedPageCount checks that count fits in the page_count field of
// dyld_chained_starts_in_segment.
func checkChainedPageCount(count uint64) error {
	if count > math.MaxUint16 {
		return fmt.Errorf("%d pages with chained fixups do not fit in the 16-bit page count", count)
	}
	return nil
}

func (f *File) createStartsInSegmentStructure(pages map[[2]int][]fixupchains.Fixup) ([]byte, error) {
	segments := f.Segments()
	segCount := len(segments)
	pageCounts := make([]int, segCount) // up to the last page that has fixups
	for key := range pages {
		pageCounts[key[0]] = max(pageCounts[key[0]], key[1]+1)
	}

	// dyld_chained_starts_in_image:
	//   uint32 seg_count
	//   uint32 seg_info_offset[seg_count]
	const startsImageHeaderSize = 4
	starts := make([]byte, startsImageHeaderSize+4*segCount)
	binary.LittleEndian.PutUint32(starts, uint32(segCount))

	for segIndex, seg := range segments {
		pageCount := pageCounts[segIndex]
		if pageCount == 0 {
			// No fixups in this segment.
			continue
		}
		segPages := make([][]fixupchains.Fixup, pageCount)
		for page := range segPages {
			segPages[page] = pages[[2]int{segIndex, page}]
		}
		pageStarts, err := segmentPageStarts(seg.Addr, segPages)
		if err != nil {
			return nil, fmt.Errorf("segment %s: %w", seg.Name, err)
		}

		// 8-byte alignment between segment records.
		for len(starts)%8 != 0 {
			starts = append(starts, 0)
		}
		binary.LittleEndian.PutUint32(
			starts[startsImageHeaderSize+4*segIndex:], uint32(len(starts)))
		starts, err = appendStartsInSegment(
			starts, seg.Addr-f.GetBaseAddress(), pageCount, pageStarts)
		if err != nil {
			return nil, fmt.Errorf("segment %s: %w", seg.Name, err)
		}
	}
	return starts, nil
}

// appendStartsInSegment appends a dyld_chained_starts_in_segment. pageStarts
// holds the entries of the pageCount pages and then the overflow entries.
func appendStartsInSegment(
	buf []byte, segmentOffset uint64, pageCount int, pageStarts []uint16,
) ([]byte, error) {
	header := fixupchains.DyldChainedStartsInSegment{
		PageSize:      uint16(chainedFixupsPageSize),
		PointerFormat: fixupchains.DYLD_CHAINED_PTR_ARM64E_KERNEL,
		SegmentOffset: segmentOffset,
		PageCount:     uint16(pageCount),
	}
	header.Size = uint32(binary.Size(header) + binary.Size(pageStarts))
	out := bytes.NewBuffer(buf)
	for _, part := range []any{header, pageStarts} {
		if err := binary.Write(out, binary.LittleEndian, part); err != nil {
			return nil, fmt.Errorf("failed to write starts in segment: %w", err)
		}
	}
	return out.Bytes(), nil
}

// segmentPageStarts returns the page_start[] array of a segment at segAddr with
// the given fixups on each page: one entry per page and then the overflow
// entries, which hold the chain starts of pages that have more than one.
func segmentPageStarts(segAddr uint64, pages [][]fixupchains.Fixup) ([]uint16, error) {
	if err := checkChainedPageCount(uint64(len(pages))); err != nil {
		return nil, err
	}
	// START_MULTI leaves 15 bits for the index, and START_NONE takes the last one.
	const maxOverflowIndex = int(fixupchains.DYLD_CHAINED_PTR_START_NONE&^
		fixupchains.DYLD_CHAINED_PTR_START_MULTI) - 1
	pageStarts := make([]uint16, len(pages))
	for page, fixups := range pages {
		offsets, err := chainStartOffsets(segAddr+uint64(page)*chainedFixupsPageSize, fixups)
		if err != nil {
			return nil, fmt.Errorf("page %d: %w", page, err)
		}
		switch len(offsets) {
		case 0:
			pageStarts[page] = uint16(fixupchains.DYLD_CHAINED_PTR_START_NONE)
		case 1:
			pageStarts[page] = offsets[0]
		default:
			// The entry is the index of the page's first chain start in
			// page_start[] itself, so it counts the entries of the pages.
			index := len(pageStarts)
			if index > maxOverflowIndex {
				return nil, fmt.Errorf(
					"page %d: chained-fixups overflow index %#x exceeds the maximum %#x",
					page, index, maxOverflowIndex)
			}
			pageStarts[page] = uint16(fixupchains.DYLD_CHAINED_PTR_START_MULTI) | uint16(index)
			offsets[len(offsets)-1] |= uint16(fixupchains.DYLD_CHAINED_PTR_START_LAST)
			pageStarts = append(pageStarts, offsets...)
		}
	}
	return pageStarts, nil
}

// chainStartOffsets returns the ascending offsets in the page at pageAddr at
// which the chains of its fixups start. A chain can cover adjacent fixups whose
// delta fits in the ARM64e pointer's 11-bit next field.
func chainStartOffsets(pageAddr uint64, fixups []fixupchains.Fixup) ([]uint16, error) {
	chainStarts, err := chainedFixupStarts(fixups)
	if err != nil {
		return nil, err
	}
	offsets := make([]uint16, 0, len(chainStarts))
	for _, fixup := range chainStarts {
		offset := fixup.Offset() - pageAddr
		if offset >= chainedFixupsPageSize {
			return nil, fmt.Errorf("fixup at %#x is not in the page at %#x (page size %#x)",
				fixup.Offset(), pageAddr, chainedFixupsPageSize)
		}
		offsets = append(offsets, uint16(offset))
	}
	// They should normally already be ordered, but dyld requires it.
	slices.Sort(offsets)
	return offsets, nil
}

func align4(v int) int {
	return (v + 3) &^ 3
}

func align8(v int) int {
	return (v + 7) &^ 7
}

func createChainedFixupsStructure(starts []byte, importBytes []byte, importsCount int, strings []byte, format fixupchains.ImportFormat) []byte {
	fixupsHeaderSize := binary.Size(fixupchains.DyldChainedFixupsHeader{})
	startsOffset := align8(fixupsHeaderSize)
	importsOffset := align4(startsOffset + len(starts))
	symbolsOffset := importsOffset + len(importBytes)
	total := align8(symbolsOffset + len(strings)) // ld64 pads the blob itself
	header := fixupchains.DyldChainedFixupsHeader{
		FixupsVersion: 0,
		StartsOffset:  uint32(startsOffset),
		ImportsOffset: uint32(importsOffset),
		SymbolsOffset: uint32(symbolsOffset),
		ImportsCount:  uint32(importsCount),
		ImportsFormat: format,
		SymbolsFormat: fixupchains.DC_SFORMAT_UNCOMPRESSED,
	}

	out := make([]byte, total)
	copy(out, header.Data())
	copy(out[startsOffset:], starts)
	copy(out[importsOffset:], importBytes)
	copy(out[symbolsOffset:], strings)
	return out
}

func (f *File) overwriteFixupEntries(exportData []byte, pages map[[2]int][]fixupchains.Fixup, importOrdinal map[string]uint32) ([]byte, error) {
	for _, fs := range pages {
		for i := range fs {
			var next uint64
			if i+1 < len(fs) {
				delta := fs[i+1].Offset() - fs[i].Offset()
				// Standalone KEXTs use ARM64E_KERNEL, whose next field is an
				// 11-bit count of 4-byte units.
				if delta%arm64eKernelStride == 0 {
					next = delta / arm64eKernelStride
				}
				if delta%arm64eKernelStride != 0 || next > arm64eMaxNext {
					// This starts a new chain on the same page.  Its offset is
					// recorded in chain_starts by createStartsInSegmentStructure.
					next = 0
				}
			}

			var value uint64
			if imp, ok := fs[i].(fixupchains.DyldChainedPtrArm64eBind); ok {
				ordinal, ok := importOrdinal[imp.Name()]
				if !ok {
					return nil, fmt.Errorf(
						"missing import ordinal for %s",
						imp.Name(),
					)
				}

				bind, err := fixupchains.NewDyldChainedPtrArm64eBind(imp.Fixup, uint16(ordinal), imp.SignExtendedAddend(), next, imp.Name())
				if err != nil {
					return nil, err
				}
				value = bind.Pointer
			} else if imp, ok := fs[i].(fixupchains.DyldChainedPtrArm64eAuthBind); ok {
				ordinal, ok := importOrdinal[imp.Name()]
				if !ok {
					return nil, fmt.Errorf("missing import ordinal for %s", imp.Name())
				}
				bind := fixupchains.NewDyldChainedPtrArm64eAuthBind(imp.Fixup, uint16(ordinal), uint16(imp.Diversity()), imp.AddrDiv(), imp.Key(), next, imp.Name())
				value = bind.Pointer
			} else if imp, ok := fs[i].(fixupchains.DyldChainedPtrArm64eAuthRebase); ok {
				rebase := fixupchains.NewDyldChainedPtrArm64eAuthRebase(imp.Fixup, imp.Target(), uint16(imp.Diversity()), imp.AddrDiv(), imp.Key(), next)
				value = rebase.Pointer
			} else if imp, ok := fs[i].(fixupchains.DyldChainedPtrArm64eRebase); ok {
				rebase := fixupchains.NewDyldChainedPtrArm64eRebase(imp.Fixup, imp.Pointer, next)
				value = rebase.Pointer
			}

			offset, err := f.GetOffset(fs[i].Offset())
			if err != nil {
				return nil, err
			}

			binary.LittleEndian.PutUint64(exportData[offset:offset+8], value)
		}
	}
	return exportData, nil
}

const (
	chainedFixupsPageSize = uint64(0x1000)
	arm64eKernelStride    = uint64(4)
	arm64eMaxNext         = uint64(0x7ff)
)

// chainedFixupStarts returns the fixups that need an entry in page_start or
// chain_starts. A gap too large for an ARM64e next field terminates one chain
// and begins the next; it is not an error.
func chainedFixupStarts(fixups []fixupchains.Fixup) ([]fixupchains.Fixup, error) {
	if len(fixups) == 0 {
		return nil, nil
	}

	starts := make([]fixupchains.Fixup, 0, 1)
	starts = append(starts, fixups[0])
	for i := 1; i < len(fixups); i++ {
		delta := fixups[i].Offset() - fixups[i-1].Offset()
		if delta%arm64eKernelStride != 0 || delta/arm64eKernelStride > arm64eMaxNext {
			starts = append(starts, fixups[i])
		}
	}
	return starts, nil
}

// optimize LC_DYLD_EXPORTS_TRIE
func (f *File) createExportsTree(offset uint32) ([]byte, Load, []trie.TrieExport, error) {
	if dexpTrie := f.DyldExportsTrie(); dexpTrie != nil {
		exports, err := f.loadExports()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed to get LC_DYLD_EXPORTS_TRIE exports: %v", err)
		}
		dat, err := f.readPayload(uint64(dexpTrie.Offset), uint64(dexpTrie.Size))
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed to read LC_DYLD_EXPORTS_TRIE data: %v", err)
		}

		dexpTrie.Offset = offset
		dexpTrie.Size = uint32(len(dat))
		return dat, dexpTrie, exports, nil
	}
	return nil, nil, nil, nil
}

// optimize LC_DATA_IN_CODE
func (f *File) createDataInCode(offset uint32) ([]byte, Load, error) {
	if dataNCode := f.DataInCode(); dataNCode != nil {
		dat, err := f.readPayload(uint64(dataNCode.Offset), uint64(dataNCode.Size))
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read LC_DATA_IN_CODE data: %v", err)
		}

		dataNCode.Offset = offset
		dataNCode.Size = uint32(len(dat))
		return dat, dataNCode, nil
	}
	return nil, nil, nil
}

// Reconstruct LC_SEGMENT_SPLIT_INFO
func (f *File) createSegmentSplitInfo(offset uint32, references []*types.SplitInfoEntry) ([]byte, Load, error) {
	// The first element is the macho_header
	sections := []types.Section{{}}
	for _, l := range f.Loads {
		if s, ok := l.(*Segment); ok {
			for j := uint32(0); j < s.Nsect; j++ {
				sections = append(sections, *f.Sections[j+s.Firstsect])
			}
		}
	}

	type FromOffsetMap map[uint8][]uint64
	type ToOffsetMap map[uint64]FromOffsetMap
	type WholeMap map[uint32]ToOffsetMap
	whole := make(WholeMap)
	for _, entry := range references {
		fromSectionIndex, fromSectionOffset, ok := f.splitInfoSectionLocation(sections, entry.SourceVmAddr, false)
		if !ok {
			return nil, nil, fmt.Errorf("split-info source %#x is not in an exported section", entry.SourceVmAddr)
		}
		toSectionIndex, toSectionOffset, ok := f.splitInfoSectionLocation(sections, entry.TargetVmAddr, true)
		if !ok {
			return nil, nil, fmt.Errorf("split-info target %#x is not in the exported image", entry.TargetVmAddr)
		}

		comboIndex := fromSectionIndex<<16 | toSectionIndex
		toOffsets, ok := whole[uint32(comboIndex)]
		if !ok {
			toOffsets = make(ToOffsetMap)
		}
		fromOffsets, ok := toOffsets[toSectionOffset]
		if !ok {
			fromOffsets = make(FromOffsetMap)
		}
		offsets, ok := fromOffsets[uint8(entry.Kind)]
		if !ok {
			offsets = make([]uint64, 0)
		}
		offsets = append(offsets, fromSectionOffset)
		fromOffsets[uint8(entry.Kind)] = offsets
		toOffsets[toSectionOffset] = fromOffsets
		whole[uint32(comboIndex)] = toOffsets
	}

	var splitSegInfoBuf bytes.Buffer
	binary.Write(&splitSegInfoBuf, f.ByteOrder, uint8(types.DYLD_CACHE_ADJ_V2_FORMAT))
	trie.EncodeUleb128(&splitSegInfoBuf, uint64(len(whole)))
	// Emit in ld64's order (sorted by from/to section, to offset and kind) so
	// the output is deterministic.
	combos := make([]uint32, 0, len(whole))
	for comboIndex := range whole {
		combos = append(combos, comboIndex)
	}
	slices.Sort(combos)
	for _, comboIndex := range combos {
		toOffsets := whole[comboIndex]
		fromSectionIndex := comboIndex >> 16
		toSectionIndex := comboIndex & 0xFFFF

		trie.EncodeUleb128(&splitSegInfoBuf, uint64(fromSectionIndex))
		trie.EncodeUleb128(&splitSegInfoBuf, uint64(toSectionIndex))
		trie.EncodeUleb128(&splitSegInfoBuf, uint64(len(toOffsets)))

		keys := make([]uint64, 0)
		for k, _ := range toOffsets {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		var lastToOffset uint64 = 0
		for _, toSectionOffset := range keys {
			fromOffsets := toOffsets[toSectionOffset]
			toSectionDelta := toSectionOffset - uint64(lastToOffset)

			trie.EncodeUleb128(&splitSegInfoBuf, uint64(toSectionDelta))
			trie.EncodeUleb128(&splitSegInfoBuf, uint64(len(fromOffsets)))

			kinds := make([]uint8, 0, len(fromOffsets))
			for kind := range fromOffsets {
				kinds = append(kinds, kind)
			}
			slices.Sort(kinds)
			for _, kind := range kinds {
				offsets := fromOffsets[kind]
				trie.EncodeUleb128(&splitSegInfoBuf, uint64(kind))
				trie.EncodeUleb128(&splitSegInfoBuf, uint64(len(offsets)))

				slices.Sort(offsets)
				var lastFromOffset uint64 = 0
				for _, offset := range offsets {
					fromOffsetDelta := offset - uint64(lastFromOffset)
					trie.EncodeUleb128(&splitSegInfoBuf, uint64(fromOffsetDelta))
					lastFromOffset = offset
				}
			}
			lastToOffset = toSectionOffset
		}
	}
	splitSegInfoBuf.WriteByte(0x00)
	data := padLinkeditBlob(splitSegInfoBuf.Bytes())

	load := LinkEditData{
		LinkEditDataCmd: types.LinkEditDataCmd{
			LoadCmd: types.LC_SEGMENT_SPLIT_INFO,
			Len:     uint32(binary.Size(types.LinkEditDataCmd{})),
			Offset:  offset,
			Size:    uint32(len(data)),
		},
	}

	return data, &load, nil
}

// splitInfoSectionLocation returns the split-seg section index and offset that
// address addr. Index 0 is the mach_header, which the collection builder moves
// together with the first (__TEXT) segment. Targets may point one past the end
// of a section (e.g. section end symbols), as ld64 records them.
func (f *File) splitInfoSectionLocation(sections []types.Section, addr uint64, allowEnd bool) (int, uint64, bool) {
	for i := 1; i < len(sections); i++ {
		if sections[i].Addr <= addr && addr < sections[i].Addr+sections[i].Size {
			return i, addr - sections[i].Addr, true
		}
	}
	if allowEnd {
		for i := 1; i < len(sections); i++ {
			if sections[i].Size == 0 && addr == sections[i].Addr {
				return i, 0, true
			}
		}
		for i := 1; i < len(sections); i++ {
			if sections[i].Size > 0 && addr == sections[i].Addr+sections[i].Size {
				return i, addr - sections[i].Addr, true
			}
		}
	}
	if seg := f.FindSegmentForVMAddr(addr); seg != nil && seg.Name == "__TEXT" {
		return 0, addr - seg.Addr, true
	}
	return 0, 0, false
}

// decodeOff12 returns the byte offset encoded by an ARM64 imm12 load/store or ADD.
func decodeOff12(instruction uint32) (uint64, bool) {
	if instruction&0x3B000000 == 0x39000000 {
		imm := uint64((instruction >> 10) & 0xFFF)
		switch instruction & 0xC0000000 {
		case 0x00000000:
			if instruction&0x04800000 == 0x04800000 {
				return imm * 16, true
			}
			return imm, true
		case 0x40000000:
			return imm * 2, true
		case 0x80000000:
			return imm * 4, true
		default:
			return imm * 8, true
		}
	}
	if instruction&0xFFC00000 == 0x91000000 {
		return uint64((instruction >> 10) & 0xFFF), true
	}
	return 0, false
}

// finalSplitInfoReferences describes the references of the exported image as
// ld64 would: in the exported address space and after the export rewrote them.
// Cache references are not usable as-is: external calls now go through auth
// stubs, external pointers became binds (which split-seg info never records),
// and targets outside this image cannot be adjusted by a collection builder.
func (f *File) finalSplitInfoReferences(exportData []byte, segMap exportSegMap, references []*types.SplitInfoEntry, binds map[uint64]Symbol, rebases, others map[uint64]uint64, auths map[uint64]chainedFixupAuth) ([]*types.SplitInfoEntry, error) {
	inImage := func(addr uint64) bool {
		for _, seg := range f.Segments() {
			if seg.Name != "__LINKEDIT" && seg.Addr <= addr && addr <= seg.Addr+seg.Memsz {
				return true
			}
		}
		return false
	}
	type key struct {
		source uint64
		kind   types.SplitInfoKind
	}
	seen := make(map[key]struct{})
	var out []*types.SplitInfoEntry
	add := func(kind types.SplitInfoKind, source, target uint64) {
		k := key{source, kind}
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, &types.SplitInfoEntry{Kind: kind, SourceVmAddr: source, TargetVmAddr: target})
	}
	for _, ref := range references {
		source, err := segMap.RemapAddress(ref.SourceVmAddr)
		if err != nil {
			return nil, fmt.Errorf("failed to remap split-info source %#x: %w", ref.SourceVmAddr, err)
		}
		switch ref.Kind {
		case types.DYLD_CACHE_ADJ_V2_POINTER_64, types.DYLD_CACHE_ADJ_V2_THREADED_POINTER_64:
			if _, ok := binds[source]; ok {
				continue
			}
			if target, ok := rebases[source]; ok && inImage(target) {
				// ld64 describes authenticated (arm64e) pointers as threaded
				// pointers and plain rebases as regular pointers.
				kind := types.DYLD_CACHE_ADJ_V2_POINTER_64
				if _, isAuth := auths[source]; isAuth {
					kind = types.DYLD_CACHE_ADJ_V2_THREADED_POINTER_64
				}
				add(kind, source, target)
			}
		case types.DYLD_CACHE_ADJ_V2_ARM64_OFF12:
			target, ok := others[source]
			if !ok || !inImage(target) {
				continue
			}
			// The instruction addresses the page loaded by its ADRP plus the
			// encoded page offset. The builder re-encodes it from the target's
			// page offset, so describe exactly that address.
			if off, err := f.GetOffset(source); err == nil && off+4 <= uint64(len(exportData)) {
				if encoded, ok := decodeOff12(binary.LittleEndian.Uint32(exportData[off:])); ok {
					page := target &^ uint64(0xFFF)
					if ref.ExtraVmAddr != 0 {
						if adrp, err := segMap.RemapAddress(ref.ExtraVmAddr); err == nil {
							if t, ok := others[adrp]; ok && inImage(t) {
								page = t &^ uint64(0xFFF)
							}
						}
					}
					if target = page | encoded; !inImage(target) {
						continue
					}
				}
			}
			add(ref.Kind, source, target)
		default:
			if target, ok := others[source]; ok && inImage(target) {
				add(ref.Kind, source, target)
			}
		}
	}
	// Auth stubs: ADRP + ADD address their GOT slot.
	stubSlots, err := f.authStubSlots(exportData)
	if err != nil {
		return nil, err
	}
	for stub, slot := range stubSlots {
		add(types.DYLD_CACHE_ADJ_V2_ARM64_ADRP, stub, slot)
		add(types.DYLD_CACHE_ADJ_V2_ARM64_OFF12, stub+4, slot)
	}
	return out, nil
}

// optimize LC_FUNCTION_STARTS
func (f *File) createFunctionStarts(offset uint32, starts []uint64) ([]byte, Load, error) {
	if fstarts := f.FunctionStarts(); fstarts != nil {
		var dat []byte
		if starts != nil {
			dat = encodeFunctionStarts(f.GetBaseAddress(), starts)
		} else {
			var err error
			dat, err = f.readPayload(uint64(fstarts.Offset), uint64(fstarts.Size))
			if err != nil {
				return nil, nil, fmt.Errorf("failed to read LC_FUNCTION_STARTS data: %v", err)
			}
		}

		fstarts.Offset = offset
		fstarts.Size = uint32(len(dat))
		return dat, fstarts, nil
	}
	return nil, nil, nil
}

// remappedFunctionStarts returns the LC_FUNCTION_STARTS addresses of the
// source image in the exported address space (nil without function starts).
// The encoding is relative to the image's __TEXT, whose distance to the code
// differs between a kernelcache entry and the exported image, so the raw
// table cannot be copied.
func (f *File) remappedFunctionStarts(segMap exportSegMap) ([]uint64, error) {
	fstarts := f.FunctionStarts()
	if fstarts == nil {
		return nil, nil
	}
	dat, err := f.readPayload(uint64(fstarts.Offset), uint64(fstarts.Size))
	if err != nil {
		return nil, fmt.Errorf("failed to read LC_FUNCTION_STARTS data: %v", err)
	}
	r := bytes.NewReader(dat)
	addr := f.GetBaseAddress()
	starts := make([]uint64, 0)
	for r.Len() > 0 {
		delta, err := trie.ReadUleb128(r)
		if err != nil || delta == 0 {
			break
		}
		addr += delta
		newAddr, err := segMap.RemapAddress(addr)
		if err != nil {
			return nil, fmt.Errorf("failed to remap function start %#x: %w", addr, err)
		}
		starts = append(starts, newAddr)
	}
	slices.Sort(starts)
	return slices.Compact(starts), nil
}

// encodeFunctionStarts encodes LC_FUNCTION_STARTS as ld64 does: ULEB128 deltas
// starting at the mach_header and a terminating zero.
func encodeFunctionStarts(base uint64, starts []uint64) []byte {
	var buf bytes.Buffer
	last := base
	for _, start := range starts {
		trie.EncodeUleb128(&buf, start-last)
		last = start
	}
	buf.WriteByte(0)
	return padLinkeditBlob(buf.Bytes())
}

// padLinkeditBlob zero-pads LINKEDIT data to pointer alignment. ld64 includes
// this padding in the load command's datasize.
func padLinkeditBlob(data []byte) []byte {
	for len(data)%8 != 0 {
		data = append(data, 0)
	}
	return data
}

// optimize LC_FUNCTION_VARIANTS
func (f *File) createFunctionVariants(offset uint32) ([]byte, Load, error) {
	if fvars := f.FunctionVariants(); fvars != nil {
		dat, err := f.readPayload(uint64(fvars.Offset), uint64(fvars.Size))
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read LC_FUNCTION_VARIANTS data: %v", err)
		}

		fvars.Offset = offset
		fvars.Size = uint32(len(dat))
		return dat, fvars, nil
	}
	return nil, nil, nil
}

// optimize LC_FUNCTION_VARIANT_FIXUPS
func (f *File) createFunctionVariantFixups(offset uint32) ([]byte, Load, error) {
	if fvfix := f.FunctionVariantFixups(); fvfix != nil {
		dat, err := f.readPayload(uint64(fvfix.Offset), uint64(fvfix.Size))
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read LC_FUNCTION_VARIANT_FIXUPS data: %v", err)
		}

		fvfix.Offset = offset
		fvfix.Size = uint32(len(dat))
		return dat, fvfix, nil
	}
	return nil, nil, nil
}

// optimize LC_DYLD_INFO|LC_DYLD_INFO_ONLY
func (f *File) createDyldInfo(offset uint32) ([]byte, Load, error) {
	var load Load
	var info *DyldInfo
	if dinfo := f.DyldInfo(); dinfo != nil {
		load, info = dinfo, dinfo
	} else if only := f.DyldInfoOnly(); only != nil {
		load, info = only, &only.DyldInfo
	} else {
		return nil, nil, nil
	}
	dat, err := f.moveDyldInfo(info, offset)
	if err != nil {
		return nil, nil, err
	}
	return dat, load, nil
}

// moveDyldInfo returns the opcode lists of info back to back and changes their
// offsets to follow each other from offset.
func (f *File) moveDyldInfo(info *DyldInfo, offset uint32) ([]byte, error) {
	buf := make([]byte, 0)
	for _, list := range []struct {
		name string
		off  *uint32
		size uint32
	}{
		{"rebase", &info.RebaseOff, info.RebaseSize},
		{"bind", &info.BindOff, info.BindSize},
		{"weak bind", &info.WeakBindOff, info.WeakBindSize},
		{"lazy bind", &info.LazyBindOff, info.LazyBindSize},
		{"export", &info.ExportOff, info.ExportSize},
	} {
		if list.size == 0 {
			continue
		}
		dat, err := f.readPayload(uint64(*list.off), uint64(list.size))
		if err != nil {
			return nil, fmt.Errorf("failed to read %s %s data: %v", info.LoadCmd, list.name, err)
		}
		buf = append(buf, dat...)
		*list.off = offset
		offset += list.size
	}
	return buf, nil
}

func (f *File) createSymtab(offset uint32, segMap exportSegMap, locals []Symbol, exports []trie.TrieExport) (uint32, uint32, uint32, []byte, []byte, error) {
	nLocalSyms, nExtdefSyms, nUndefSyms, symtab, strtab, _, err := f.createSymtabWithIndexMap(offset, segMap, locals, exports)
	return nLocalSyms, nExtdefSyms, nUndefSyms, symtab, strtab, err
}

// createSymtabWithIndexMap also returns the new symbol table index of every
// entry of f.Symtab.Syms (or -1 when it was dropped) for the indirect table.
func (f *File) createSymtabWithIndexMap(offset uint32, segMap exportSegMap, locals []Symbol, exports []trie.TrieExport) (uint32, uint32, uint32, []byte, []byte, []int, error) {
	// Collect all symbols into three categories for correct DYSYMTAB ordering:
	// locals first, then external defined, then undefined.
	type symEntry struct {
		sym  Symbol
		name string
		orig int // index in f.Symtab.Syms, or -1
	}
	var localSyms, extdefSyms, undefSyms []symEntry
	// Extra symbols that name one of this image's imports are the kernelcache
	// definitions used to resolve them. They are not definitions of this image
	// and must stay undefined, or a rebuilt collection would link other images
	// against these stale absolute addresses.
	imports := make(map[string]struct{})
	if f.Symtab != nil {
		for _, sym := range f.Symtab.Syms {
			if sym.Type.IsUndefinedSym() {
				imports[sym.Name] = struct{}{}
			}
		}
	}
	remap := func(sym Symbol) (Symbol, error) {
		if segMap == nil || !sym.Type.IsDefinedInSection() || sym.Value == 0 {
			return sym, nil
		}
		value, err := segMap.RemapAddress(sym.Value)
		if err != nil {
			return Symbol{}, fmt.Errorf("failed to remap symbol %s at %#x: %w", sym.Name, sym.Value, err)
		}
		sym.Value = value
		return sym, nil
	}

	// extra symbols (unmapped locals from DSC, or resolved imports from fileset KC)
	for _, lsym := range locals {
		if _, isImport := imports[lsym.Name]; isImport && lsym.Type.IsExternalSym() {
			continue
		}
		var err error
		lsym, err = remap(lsym)
		if err != nil {
			return 0, 0, 0, nil, nil, nil, err
		}
		e := symEntry{sym: lsym, name: lsym.Name, orig: -1}
		switch {
		case !lsym.Type.IsExternalSym():
			localSyms = append(localSyms, e)
		case lsym.Type.IsUndefinedSym():
			// Extra imports carry their resolved target only for matching.
			e.sym.Value = 0
			undefSyms = append(undefSyms, e)
		default:
			extdefSyms = append(extdefSyms, e)
		}
	}
	// original symbol table entries
	if f.Symtab != nil {
		for idx, sym := range f.Symtab.Syms {
			if sym.Name == "<redacted>" {
				continue
			}
			var err error
			sym, err = remap(sym)
			if err != nil {
				return 0, 0, 0, nil, nil, nil, err
			}
			e := symEntry{sym: sym, name: sym.Name, orig: idx}
			switch {
			case !sym.Type.IsExternalSym():
				localSyms = append(localSyms, e)
			case sym.Type.IsUndefinedSym():
				undefSyms = append(undefSyms, e)
			default:
				extdefSyms = append(extdefSyms, e)
			}
		}
	}
	// Re-exports and absolute exports from LC_DYLD_EXPORTS_TRIE (external defined).
	for _, exp := range exports {
		switch {
		case exp.Flags.ReExport():
			target := exp.ReExport
			if target == "" {
				// An empty trie import name means re-exported under the same name.
				target = exp.Name
			}
			extdefSyms = append(extdefSyms, symEntry{
				sym: Symbol{
					Name:         exp.Name,
					IndirectName: target,
					Type:         (types.N_INDR | types.N_EXT),
					Sect:         0,
					Desc:         0,
					Value:        exp.Address,
				},
				name: exp.Name,
				orig: -1,
			})
		case exp.Flags.Absolute():
			extdefSyms = append(extdefSyms, symEntry{
				sym:  Symbol{Name: exp.Name, Type: types.N_ABS | types.N_EXT, Value: exp.Address},
				name: exp.Name,
				orig: -1,
			})
		case exp.Flags.ThreadLocal():
			slog.Debug("skipping thread-local trie export; retaining any existing symtab entry", "name", exp.Name)
		}
	}

	nLocalSyms := uint32(len(localSyms))
	nExtdefSyms := uint32(len(extdefSyms))
	nUndefSyms := uint32(len(undefSyms))

	var buf bytes.Buffer
	var newSymNames bytes.Buffer

	// Lay out the string pool like Apple's tools do for binaries without
	// debug stabs: four zero bytes, then the names of the external defined,
	// undefined and local symbols (each in symbol table order), padded to the
	// pointer size.
	// Indirect symbols store their target name immediately after their own name.
	newSymNames.Write([]byte{0, 0, 0, 0})
	strx := make(map[*symEntry]uint32)
	indirectStrx := make(map[*symEntry]uint32)
	for _, group := range [][]symEntry{extdefSyms, undefSyms, localSyms} {
		for i := range group {
			e := &group[i]
			if e.name != "" {
				strx[e] = uint32(newSymNames.Len())
				newSymNames.WriteString(e.name + "\x00")
			}
			if e.sym.Type.IsIndirectSym() && e.sym.IndirectName != "" {
				indirectStrx[e] = uint32(newSymNames.Len())
				newSymNames.WriteString(e.sym.IndirectName + "\x00")
			}
		}
	}
	newSymNames.Write(make([]byte, pointerAlignPad(newSymNames.Len(), f.pointerSize())))
	// write symbols in DYSYMTAB order: locals, external defined, undefined
	writeSym := func(e *symEntry) error {
		nlist := types.Nlist{
			Name: strx[e],
			Type: e.sym.Type,
			Sect: e.sym.Sect,
			Desc: e.sym.Desc,
		}
		value := e.sym.Value
		if e.sym.Type.IsIndirectSym() {
			// N_INDR values index the rebuilt pool, not the source string table.
			value = uint64(indirectStrx[e])
		}
		// 32-bit files carry 12-byte nlist entries
		var entry any = types.Nlist64{Nlist: nlist, Value: value}
		if !f.is64bit() {
			entry = types.Nlist32{Nlist: nlist, Value: uint32(value)}
		}
		return binary.Write(&buf, binary.LittleEndian, entry)
	}
	var indexMap []int
	if f.Symtab != nil {
		indexMap = make([]int, len(f.Symtab.Syms))
		for i := range indexMap {
			indexMap[i] = -1
		}
	}
	next := 0
	for _, group := range []struct {
		kind    string
		entries []symEntry
	}{{"local", localSyms}, {"extdef", extdefSyms}, {"undef", undefSyms}} {
		for i := range group.entries {
			e := &group.entries[i]
			if err := writeSym(e); err != nil {
				return 0, 0, 0, nil, nil, nil, fmt.Errorf("failed to write %s symbol to NEW linkedit data: %v", group.kind, err)
			}
			if e.orig >= 0 {
				indexMap[e.orig] = next
			}
			next++
		}
	}

	return nLocalSyms, nExtdefSyms, nUndefSyms, buf.Bytes(), newSymNames.Bytes(), indexMap, nil
}

// createIndirectSymtab copies the indirect symbol table, renumbering entries
// to the rebuilt symbol table. Sentinel values (INDIRECT_SYMBOL_LOCAL,
// INDIRECT_SYMBOL_ABS) are kept.
func (f *File) createIndirectSymtab(indexMap []int, fallback ...func(entry int) (uint32, bool)) ([]byte, error) {
	for idx, indSym := range f.Dysymtab.IndirectSyms {
		if indSym&(types.INDIRECT_SYMBOL_LOCAL|types.INDIRECT_SYMBOL_ABS) != 0 {
			continue
		}
		if int(indSym) >= len(indexMap) || indexMap[indSym] < 0 {
			if len(fallback) > 0 && fallback[0] != nil {
				if newIndex, ok := fallback[0](idx); ok {
					f.Dysymtab.IndirectSyms[idx] = newIndex
					continue
				}
			}
			// The symbol is not part of the rebuilt table (e.g. <redacted>).
			f.Dysymtab.IndirectSyms[idx] = types.INDIRECT_SYMBOL_LOCAL
			continue
		}
		f.Dysymtab.IndirectSyms[idx] = uint32(indexMap[indSym])
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, f.Dysymtab.IndirectSyms); err != nil {
		return nil, fmt.Errorf("failed to write indirect symbol table to NEW linkedit data: %v", err)
	}
	return buf.Bytes(), nil
}

// indirectSymbolFromBinds names indirect symbol table entries whose original
// symbol is unknown (a stripped kernel collection keeps the table but not the
// symbols). A pointer slot takes the import bound there; an auth stub takes the
// import of the GOT slot it loads (stubSlots, see authStubSlots).
func (f *File) indirectSymbolFromBinds(
	symtab, strtab []byte, binds map[uint64]Symbol, stubSlots map[uint64]uint64,
) func(int) (uint32, bool) {
	undefined := make(map[string]uint32)
	for i := 0; i+16 <= len(symtab); i += 16 {
		strx := binary.LittleEndian.Uint32(symtab[i:])
		ntype := types.NType(symtab[i+4])
		if !ntype.IsUndefinedSym() || int(strx) >= len(strtab) {
			continue
		}
		name := strtab[strx:]
		if end := bytes.IndexByte(name, 0); end >= 0 {
			name = name[:end]
		}
		undefined[string(name)] = uint32(i / 16)
	}
	return func(entry int) (uint32, bool) {
		for _, sec := range f.Sections {
			start := uint64(sec.Reserved1)
			var slot uint64
			switch {
			case sec.Flags.IsNonLazySymbolPointers() || sec.Flags.IsLazySymbolPointers():
				count := sec.Size / f.pointerSize()
				if uint64(entry) < start || uint64(entry) >= start+count {
					continue
				}
				slot = sec.Addr + (uint64(entry)-start)*f.pointerSize()
			case sec.Name == "__auth_stubs":
				if uint64(entry) < start || uint64(entry) >= start+sec.Size/authStubSize {
					continue
				}
				var ok bool
				if slot, ok = stubSlots[sec.Addr+(uint64(entry)-start)*authStubSize]; !ok {
					return 0, false
				}
			default:
				continue
			}
			if sym, ok := binds[slot]; ok {
				index, ok := undefined[sym.Name]
				return index, ok
			}
			return 0, false
		}
		return 0, false
	}
}

func (f *File) createSymtabLoads(symtabOffset, indirectSymtabOffset, stringPoolOffset, stringPoolSize, nLocalSyms, nExtdefSyms, nUndefSyms uint32) (Load, Load) {
	f.Symtab.Nsyms = nLocalSyms + nExtdefSyms + nUndefSyms
	f.Symtab.Symoff = symtabOffset
	f.Symtab.Stroff = stringPoolOffset
	f.Symtab.Strsize = stringPoolSize

	// Apple convention: when LC_DATA_IN_CODE has no data, set dataoff = symoff
	if dataNCode := f.DataInCode(); dataNCode != nil && dataNCode.Size == 0 && f.Symtab != nil {
		dataNCode.Offset = f.Symtab.Symoff
	}

	f.Dysymtab.Ilocalsym = 0
	f.Dysymtab.Nlocalsym = nLocalSyms
	f.Dysymtab.Iextdefsym = nLocalSyms
	f.Dysymtab.Nextdefsym = nExtdefSyms
	f.Dysymtab.Iundefsym = nLocalSyms + nExtdefSyms
	f.Dysymtab.Nundefsym = nUndefSyms
	f.Dysymtab.Extreloff = 0
	f.Dysymtab.Nextrel = 0
	f.Dysymtab.Locreloff = 0
	f.Dysymtab.Nlocrel = 0
	f.Dysymtab.Nindirectsyms = uint32(len(f.Dysymtab.IndirectSyms))
	f.Dysymtab.Indirectsymoff = indirectSymtabOffset

	return f.Symtab, f.Dysymtab
}

func (f *File) writeLoadCommands(buf *bytes.Buffer, loads []Load) error {
	for _, l := range loads {
		start := buf.Len()
		switch l.Command() {
		case types.LC_SEGMENT:
			fallthrough
		case types.LC_SEGMENT_64:
			seg := l.(*Segment)
			if err := seg.Write(buf, f.ByteOrder); err != nil {
				return err
			}
			for _, sect := range seg.sections {
				if err := sect.Write(buf, f.ByteOrder); err != nil {
					return err
				}
			}
		default:
			if err := l.Write(buf, f.ByteOrder); err != nil {
				return err
			}
		}
		data := buf.Bytes()[start:]
		if len(data) < 8 || uint64(f.ByteOrder.Uint32(data[4:8])) != uint64(len(data)) {
			return fmt.Errorf("serialized %s size does not match cmdsize", l.Command())
		}
	}
	return nil
}
