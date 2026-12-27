package macho

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/blacktop/go-macho/pkg/trie"
	"github.com/blacktop/go-macho/types"
)

// opcodeSegment returns the segment that a bind or rebase opcode selects.
func opcodeSegment(segs Segments, index byte) (*Segment, error) {
	if int(index) >= len(segs) {
		return nil, fmt.Errorf("segment index %d is outside the %d segments", index, len(segs))
	}
	return segs[index], nil
}

// pointerRuns bounds the opcodes that fix up several pointers, because a few
// opcode bytes can declare any count.
type pointerRuns struct {
	f    *File
	segs map[*Segment]pointerRun
}

// pointerRun is what the runs in a segment have used so far.
type pointerRun struct {
	pointers uint64
	size     uint64 // of the pointers
	end      uint64 // an offset in the segment up to which there is data
}

// add checks a run of count pointers that start stride bytes apart, the first
// at offset in seg.
func (runs *pointerRuns) add(seg *Segment, offset, count, stride uint64) error {
	size := runs.f.pointerSize()
	end, err := runs.end(seg, offset, count, stride, size)
	if err != nil {
		return err
	}
	if count == 1 { // costs its own opcode, so it needs no budget
		return nil
	}
	if end > runs.segs[seg].end {
		if err := runs.f.probeSegment(seg, end-1); err != nil {
			return fmt.Errorf("run of %d pointers ends at offset %#x in segment %s: %w",
				count, end, seg.Name, err)
		}
	}
	return runs.take(seg, count, size, end)
}

// end returns the offset at which the last byte of a run's pointers, of size
// bytes each, ends.
func (runs *pointerRuns) end(seg *Segment, offset, count, stride, size uint64) (uint64, error) {
	end, err := pointerRunEnd(runs.f.pointerLimit(seg), offset, count, stride, size)
	if err != nil {
		return 0, fmt.Errorf("%w in segment %s", err, seg.Name)
	}
	if err := checkAddrRange(seg.Addr, end); err != nil {
		return 0, fmt.Errorf("segment %s: %w", seg.Name, err)
	}
	return end, nil
}

// take counts pointers of size bytes in seg, which has data up to end. The
// pointers of one opcode list are distinct, so together they cannot take more
// bytes than that.
func (runs *pointerRuns) take(seg *Segment, count, size, end uint64) error {
	run := runs.segs[seg]
	run.end = max(run.end, end)
	if count > (run.end-run.size)/size {
		return fmt.Errorf("run of %d pointers after runs of %d does not fit the first %#x bytes "+
			"of segment %s", count, run.pointers, run.end, seg.Name)
	}
	run.pointers += count
	run.size += count * size
	if runs.segs == nil {
		runs.segs = make(map[*Segment]pointerRun)
	}
	runs.segs[seg] = run
	return nil
}

// pointerLimit returns the size of the part of seg that can hold pointers.
// Caller-supplied address maps own backing, so there it is the whole segment.
func (f *File) pointerLimit(seg *Segment) uint64 {
	if f.customAddressReader {
		return seg.Memsz
	}
	return min(seg.Memsz, seg.Filesz)
}

// probeSegment checks that there is data at offset in seg.
func (f *File) probeSegment(seg *Segment, offset uint64) error {
	var n int
	var err error
	if f.customAddressReader {
		n, err = f.cr.ReadAtAddr(make([]byte, 1), seg.Addr+offset)
	} else {
		if seg.Offset > math.MaxInt64 || offset > math.MaxInt64-seg.Offset {
			return fmt.Errorf("file offset %#x+%#x overflows", seg.Offset, offset)
		}
		n, err = f.cr.ReadAt(make([]byte, 1), int64(seg.Offset+offset))
	}
	if n == 1 {
		return nil
	}
	return fmt.Errorf("failed to read its last byte: %v", err)
}

// pointerRunEnd returns the offset at which the last byte of a run's pointers
// ends. Like dyld, it refuses a pointer outside the limit bytes of its segment.
func pointerRunEnd(limit, offset, count, stride, size uint64) (uint64, error) {
	if limit < size || offset > limit-size {
		return 0, fmt.Errorf("pointer at offset %#x is outside the %#x bytes of data",
			offset, limit)
	}
	room, step, highest := limit-size-offset, stride, offset
	if int64(stride) < 0 { // the run goes down from offset
		room, step = offset, -stride
	}
	if count > 1 && (step < size || count-1 > room/step) {
		return 0, fmt.Errorf("run of %d pointers from offset %#x with stride %d "+
			"overlaps or is outside the %#x bytes of data",
			count, offset, int64(stride), limit)
	}
	if int64(stride) > 0 {
		highest += (count - 1) * stride
	}
	return highest + size, nil
}

// readSegmentPointer reads the pointer of size bytes, 4 or 8, at offset in seg.
func (f *File) readSegmentPointer(seg *Segment, offset, size uint64) (uint64, error) {
	if seg.Offset > math.MaxInt64 || offset > math.MaxInt64-seg.Offset {
		return 0, fmt.Errorf("failed to read pointer: file offset %#x+%#x overflows",
			seg.Offset, offset)
	}
	if _, err := f.cr.Seek(int64(seg.Offset+offset), io.SeekStart); err != nil {
		return 0, fmt.Errorf("failed to read pointer: %v", err)
	}
	var buf [8]byte
	if _, err := io.ReadFull(f.cr, buf[:size]); err != nil {
		return 0, fmt.Errorf("failed to read pointer: %v", err)
	}
	if size == 4 {
		return uint64(f.ByteOrder.Uint32(buf[:])), nil
	}
	return f.ByteOrder.Uint64(buf[:]), nil
}

func (f *File) parseBinds(r *bytes.Reader, kind types.BindKind) ([]types.Bind, error) {
	p := bindParser{
		f: f, r: r, segs: f.Segments(), bind: types.Bind{Kind: kind}, runs: pointerRuns{f: f},
	}
	for {
		b, err := r.ReadByte()
		if err == io.EOF {
			return p.binds, nil
		}
		if err != nil {
			return nil, err
		}
		opcode, imm := b&types.BIND_OPCODE_MASK, b&types.BIND_IMMEDIATE_MASK
		if opcode == types.BIND_OPCODE_DONE {
			if kind != types.LAZY_KIND {
				return p.binds, nil
			}
			p.bind, p.seg = types.Bind{Kind: kind}, nil
			continue
		}
		if err := p.apply(opcode, imm); err != nil {
			return nil, err
		}
	}
}

// bindParser is the state of the bind opcode interpreter.
type bindParser struct {
	f     *File
	r     *bytes.Reader
	segs  Segments
	seg   *Segment // nil until an opcode selects one
	bind  types.Bind
	binds []types.Bind
	runs  pointerRuns

	threaded     bool         // DO_BIND fills ordinalTable instead of binding
	ordinalTable []types.Bind // binds that threaded chains refer to by ordinal
}

func (p *bindParser) apply(opcode, imm byte) error {
	switch opcode {
	case types.BIND_OPCODE_SET_DYLIB_ORDINAL_IMM, types.BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB,
		types.BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
		return p.setDylib(opcode, imm)
	case types.BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM, types.BIND_OPCODE_SET_TYPE_IMM,
		types.BIND_OPCODE_SET_ADDEND_SLEB:
		return p.setSymbol(opcode, imm)
	case types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, types.BIND_OPCODE_ADD_ADDR_ULEB:
		return p.setAddress(opcode, imm)
	case types.BIND_OPCODE_DO_BIND, types.BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB,
		types.BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED,
		types.BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
		return p.doBind(opcode, imm)
	case types.BIND_OPCODE_THREADED:
		return p.applyThreaded(imm)
	default:
		return fmt.Errorf("bad bind opcode %#02x", opcode)
	}
}

func (p *bindParser) setDylib(opcode, imm byte) error {
	ordinal := int(imm)
	switch opcode {
	case types.BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
		i, err := trie.ReadUleb128(p.r)
		if err != nil {
			return err
		}
		ordinal = int(i)
	case types.BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
		if imm != 0 { // the immediate is the low nibble of a negative ordinal
			ordinal = int(int8(types.BIND_OPCODE_MASK | imm))
		}
	}
	p.bind.Dylib = p.f.LibraryOrdinalName(ordinal)
	return nil
}

func (p *bindParser) setSymbol(opcode, imm byte) error {
	switch opcode {
	case types.BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
		s, err := readString(p.r)
		if err != nil {
			return err
		}
		p.bind.Name = strings.Trim(s, "\x00")
		p.bind.Flags = imm
	case types.BIND_OPCODE_SET_TYPE_IMM:
		p.bind.Type = imm
	case types.BIND_OPCODE_SET_ADDEND_SLEB:
		addend, err := trie.ReadSleb128(p.r)
		if err != nil {
			return err
		}
		p.bind.Addend = addend
	}
	return nil
}

func (p *bindParser) setAddress(opcode, imm byte) error {
	offset, err := trie.ReadUleb128(p.r)
	if err != nil {
		return err
	}
	if opcode == types.BIND_OPCODE_ADD_ADDR_ULEB {
		p.bind.SegOffset += offset
		return nil
	}
	p.seg, err = opcodeSegment(p.segs, imm)
	if err != nil {
		return fmt.Errorf("bind opcode: %w", err)
	}
	p.bind.SegOffset = offset
	p.bind.Start = p.seg.Addr
	p.bind.Segment = p.seg.Name
	p.bind.SegStart = p.seg.Offset
	return nil
}

func (p *bindParser) doBind(opcode, imm byte) error {
	count, skip := uint64(1), uint64(0)
	var err error
	switch opcode {
	case types.BIND_OPCODE_DO_BIND:
		if p.threaded {
			p.ordinalTable = append(p.ordinalTable, p.bind)
			return nil
		}
	case types.BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
		skip, err = trie.ReadUleb128(p.r)
	case types.BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
		skip = uint64(imm) * p.f.pointerSize()
	case types.BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
		count, skip, err = readUlebPair(p.r)
	}
	if err != nil {
		return err
	}
	return p.bindSlots(count, skip)
}

// bindSlots binds count pointers, skipping skip bytes after each.
func (p *bindParser) bindSlots(count, skip uint64) error {
	if count == 0 {
		return nil
	}
	if p.seg == nil {
		return fmt.Errorf("bind opcode at segment offset %#x before any segment is set",
			p.bind.SegOffset)
	}
	stride := skip + p.f.pointerSize()
	if err := p.checkSlots(count, stride); err != nil {
		return fmt.Errorf("bind opcode: %w", err)
	}
	for ; count > 0; count-- {
		if sec := p.f.FindSectionForVMAddr(p.seg.Addr + p.bind.SegOffset); sec != nil {
			p.bind.Section = sec.Name
		}
		p.binds = append(p.binds, p.bind)
		p.bind.SegOffset += stride
	}
	return nil
}

// checkSlots checks count pointers that start stride bytes apart. One pointer can
// be in the zero-filled end of the segment, because a bind does not read its value.
// A run of several needs file data, which is what bounds their number.
func (p *bindParser) checkSlots(count, stride uint64) error {
	if count > 1 {
		return p.runs.add(p.seg, p.bind.SegOffset, count, stride)
	}
	end, err := pointerRunEnd(p.seg.Memsz, p.bind.SegOffset, 1, stride, p.f.pointerSize())
	if err == nil {
		err = checkAddrRange(p.seg.Addr, end)
	}
	if err != nil {
		return fmt.Errorf("segment %s: %w", p.seg.Name, err)
	}
	return nil
}

func (p *bindParser) applyThreaded(imm byte) error {
	switch imm {
	case types.BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB:
		// Per LIEF, the size ld64 writes can be off by one, so ordinals are
		// checked against the binds that follow instead.
		if _, err := trie.ReadUleb128(p.r); err != nil {
			return err
		}
		p.threaded = true
		return nil
	case types.BIND_SUBOPCODE_THREADED_APPLY:
		return p.bindChain()
	default:
		return fmt.Errorf("bad threaded bind subopcode %#02x", imm)
	}
}

// bindChain follows the pointer chain that starts at the current address.
// Rebases in the chain are skipped.
func (p *bindParser) bindChain() error {
	if p.seg == nil {
		return fmt.Errorf("threaded bind at segment offset %#x before any segment is set",
			p.bind.SegOffset)
	}
	for {
		ptr, err := p.readChainPointer()
		if err != nil {
			return fmt.Errorf("threaded bind: %w", err)
		}
		if ptr&(1<<62) != 0 { // a bind, whose ordinal is bits [0..15]
			ord := ptr & 0xFFFF
			if ord >= uint64(len(p.ordinalTable)) {
				return fmt.Errorf("bind ordinal %d is outside the %d-entry ordinal table",
					ord, len(p.ordinalTable))
			}
			bind := p.ordinalTable[ord]
			bind.Value = ptr
			bind.SegOffset = p.bind.SegOffset
			p.binds = append(p.binds, bind)
		}
		delta := (ptr >> 51) & 0x7FF // bits [51..61]
		if delta == 0 {
			return nil
		}
		p.bind.SegOffset += delta * p.f.pointerSize()
	}
}

// readChainPointer reads the pointer at the current address, which must be one
// that no other chain has used up.
func (p *bindParser) readChainPointer() (uint64, error) {
	const size = 8 // whatever the image's pointer size is
	end, err := p.runs.end(p.seg, p.bind.SegOffset, 1, 0, size)
	if err != nil {
		return 0, err
	}
	ptr, err := p.f.readSegmentPointer(p.seg, p.bind.SegOffset, size)
	if err != nil {
		return 0, err
	}
	return ptr, p.runs.take(p.seg, 1, size, end)
}

func readUlebPair(r *bytes.Reader) (first, second uint64, err error) {
	first, err = trie.ReadUleb128(r)
	if err != nil {
		return 0, 0, err
	}
	second, err = trie.ReadUleb128(r)
	return first, second, err
}

func (f *File) parseRebase(r *bytes.Reader) ([]types.Rebase, error) {
	p := rebaseParser{f: f, r: r, segs: f.Segments(), runs: pointerRuns{f: f}}
	for {
		b, err := r.ReadByte()
		if err == io.EOF {
			return p.rebases, nil
		}
		if err != nil {
			return nil, err
		}
		opcode, imm := b&types.REBASE_OPCODE_MASK, b&types.REBASE_IMMEDIATE_MASK
		if opcode == types.REBASE_OPCODE_DONE {
			return p.rebases, nil
		}
		if err := p.apply(opcode, imm); err != nil {
			return nil, err
		}
	}
}

// rebaseParser is the state of the rebase opcode interpreter.
type rebaseParser struct {
	f       *File
	r       *bytes.Reader
	segs    Segments
	seg     *Segment // nil until an opcode selects one
	rebase  types.Rebase
	rebases []types.Rebase
	runs    pointerRuns
}

func (p *rebaseParser) apply(opcode, imm byte) error {
	switch opcode {
	case types.REBASE_OPCODE_SET_TYPE_IMM:
		p.rebase.Type = imm
		return nil
	case types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, types.REBASE_OPCODE_ADD_ADDR_ULEB:
		return p.setAddress(opcode, imm)
	case types.REBASE_OPCODE_ADD_ADDR_IMM_SCALED:
		p.rebase.Offset += uint64(imm) * p.f.pointerSize()
		return nil
	case types.REBASE_OPCODE_DO_REBASE_IMM_TIMES, types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES,
		types.REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB,
		types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB:
		return p.doRebase(opcode, imm)
	default:
		return fmt.Errorf("bad rebase opcode %#02x", opcode)
	}
}

func (p *rebaseParser) setAddress(opcode, imm byte) error {
	offset, err := trie.ReadUleb128(p.r)
	if err != nil {
		return err
	}
	if opcode == types.REBASE_OPCODE_ADD_ADDR_ULEB {
		p.rebase.Offset += offset
		return nil
	}
	p.seg, err = opcodeSegment(p.segs, imm)
	if err != nil {
		return fmt.Errorf("rebase opcode: %w", err)
	}
	p.rebase.Start = p.seg.Addr
	p.rebase.Segment = p.seg.Name
	p.rebase.Offset = offset
	return nil
}

func (p *rebaseParser) doRebase(opcode, imm byte) error {
	count, skip := uint64(1), uint64(0)
	var err error
	switch opcode {
	case types.REBASE_OPCODE_DO_REBASE_IMM_TIMES:
		count = uint64(imm)
	case types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES:
		count, err = trie.ReadUleb128(p.r)
	case types.REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB:
		skip, err = trie.ReadUleb128(p.r)
	case types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB:
		count, skip, err = readUlebPair(p.r)
	}
	if err != nil {
		return err
	}
	return p.rebaseSlots(count, skip)
}

// rebaseSlots rebases count pointers, skipping skip bytes after each.
func (p *rebaseParser) rebaseSlots(count, skip uint64) error {
	if count == 0 {
		return nil
	}
	if p.seg == nil {
		return fmt.Errorf("rebase opcode at segment offset %#x before any segment is set",
			p.rebase.Offset)
	}
	size := p.f.pointerSize()
	stride := skip + size
	if err := p.runs.add(p.seg, p.rebase.Offset, count, stride); err != nil {
		return fmt.Errorf("rebase opcode: %w", err)
	}
	for ; count > 0; count-- {
		value, err := p.f.readSegmentPointer(p.seg, p.rebase.Offset, size)
		if err != nil {
			return err
		}
		p.rebase.Value = value
		if sec := p.f.FindSectionForVMAddr(p.seg.Addr + p.rebase.Offset); sec != nil {
			p.rebase.Section = sec.Name
		}
		p.rebases = append(p.rebases, p.rebase)
		p.rebase.Offset += stride
	}
	return nil
}
