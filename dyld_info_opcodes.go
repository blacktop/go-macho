package macho

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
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

func (f *File) parseBinds(r *bytes.Reader, kind types.BindKind) ([]types.Bind, error) {
	p := bindParser{f: f, r: r, segs: f.Segments(), bind: types.Bind{Kind: kind}}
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
	if count > 0 && p.seg == nil {
		return fmt.Errorf("bind opcode at segment offset %#x before any segment is set",
			p.bind.SegOffset)
	}
	for ; count > 0; count-- {
		if sec := p.f.FindSectionForVMAddr(p.seg.Addr + p.bind.SegOffset); sec != nil {
			p.bind.Section = sec.Name
		}
		p.binds = append(p.binds, p.bind)
		p.bind.SegOffset += skip + p.f.pointerSize()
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
		var ptr uint64
		p.f.cr.Seek(int64(p.seg.Offset+p.bind.SegOffset), io.SeekStart)
		if err := binary.Read(p.f.cr, p.f.ByteOrder, &ptr); err != nil {
			return fmt.Errorf("failed to read pointer: %v", err)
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

func readUlebPair(r *bytes.Reader) (first, second uint64, err error) {
	first, err = trie.ReadUleb128(r)
	if err != nil {
		return 0, 0, err
	}
	second, err = trie.ReadUleb128(r)
	return first, second, err
}

func (f *File) parseRebase(r *bytes.Reader) ([]types.Rebase, error) {
	p := rebaseParser{f: f, r: r, segs: f.Segments()}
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
	if count > 0 && p.seg == nil {
		return fmt.Errorf("rebase opcode at segment offset %#x before any segment is set",
			p.rebase.Offset)
	}
	for ; count > 0; count-- {
		p.f.cr.Seek(int64(p.seg.Offset+p.rebase.Offset), io.SeekStart)
		if err := binary.Read(p.f.cr, p.f.ByteOrder, &p.rebase.Value); err != nil {
			return fmt.Errorf("failed to read pointer: %v", err)
		}
		if sec := p.f.FindSectionForVMAddr(p.seg.Addr + p.rebase.Offset); sec != nil {
			p.rebase.Section = sec.Name
		}
		p.rebases = append(p.rebases, p.rebase)
		p.rebase.Offset += skip + p.f.pointerSize()
	}
	return nil
}
