package macho

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/blacktop/go-macho/internal/saferio"
	"github.com/blacktop/go-macho/pkg/codesign"
	"github.com/blacktop/go-macho/pkg/fixupchains"
	"github.com/blacktop/go-macho/types"
)

// A Load represents any Mach-O load command.
type Load interface {
	Command() types.LoadCmd
	LoadSize() uint32 // Need the TOC for alignment, sigh.
	Raw() []byte
	Write(buf *bytes.Buffer, o binary.ByteOrder) error
	String() string
	MarshalJSON() ([]byte, error)
}

// LoadCmdBytes is a command-tagged sequence of bytes.
// This is used for Load Commands that are not (yet)
// interesting to us, and to common up this behavior for
// all those that are.
type LoadCmdBytes struct {
	types.LoadCmd
	LoadBytes
}

func (s LoadCmdBytes) String() string {
	return s.LoadCmd.String() + ": " + s.LoadBytes.String()
}
func (s LoadCmdBytes) Copy() LoadCmdBytes {
	return LoadCmdBytes{LoadCmd: s.LoadCmd, LoadBytes: s.LoadBytes.Copy()}
}

// A LoadBytes is the uninterpreted bytes of a Mach-O load command.
type LoadBytes []byte

func (b LoadBytes) String() string {
	var s strings.Builder
	s.WriteString("[")
	for i, a := range b {
		if i > 0 {
			s.WriteString(" ")
			if len(b) > 48 && i >= 16 {
				s.WriteString(fmt.Sprintf("... (%d bytes)", len(b)))
				break
			}
		}
		s.WriteString(fmt.Sprintf("%x", a))
	}
	s.WriteString("]")
	return s.String()
}
func (b LoadBytes) MarshalJSON() ([]byte, error) {
	return json.Marshal(&struct {
		LoadCmd string `json:"load_cmd"`
		Data    []byte `json:"data,omitempty"`
	}{
		LoadCmd: "unknown",
		Data:    b,
	})
}
func (b LoadBytes) Raw() []byte      { return b }
func (b LoadBytes) Copy() LoadBytes  { return LoadBytes(append([]byte{}, b...)) }
func (b LoadBytes) LoadSize() uint32 { return uint32(len(b)) }
func (b LoadBytes) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	_, err := buf.Write(b)
	return err
}

func pointerAlign(sz uint32) uint32 {
	if (sz % 8) != 0 {
		sz += 8 - (sz % 8)
	}
	return sz
}

func padLoadCommand(buf *bytes.Buffer, start int, cmd types.LoadCmd, size uint32) error {
	written := buf.Len() - start
	if uint64(written) > uint64(size) {
		return fmt.Errorf(
			"%s cmdsize %d is smaller than the %d bytes written; "+
				"Len must be recalculated (e.g. via LoadSize) after changing Name",
			cmd, size, written,
		)
	}
	if uint64(size) > uint64(^uint(0)>>1) {
		return fmt.Errorf("%s cmdsize %d exceeds buffer limits", cmd, size)
	}
	if pad := int(size) - written; pad > 0 {
		buf.Write(make([]byte, pad))
	}
	return nil
}

/*******************************************************************************
 * SEGMENT
 *******************************************************************************/

// A SegmentHeader is the header for a Mach-O 32-bit or 64-bit load segment command.
type SegmentHeader struct {
	types.LoadCmd
	Len       uint32
	Name      string
	Addr      uint64
	Memsz     uint64
	Offset    uint64
	Filesz    uint64
	Maxprot   types.VmProtection
	Prot      types.VmProtection
	Nsect     uint32
	Flag      types.SegFlag
	Firstsect uint32
}

func (s *SegmentHeader) String() string {
	return fmt.Sprintf(
		"[SegmentHeader] %s, len=%#x, addr=%#x, memsz=%#x, offset=%#x, filesz=%#x, maxprot=%#x, prot=%#x, nsect=%d, flag=%#x, firstsect=%d",
		s.Name, s.Len, s.Addr, s.Memsz, s.Offset, s.Filesz, s.Maxprot, s.Prot, s.Nsect, s.Flag, s.Firstsect)
}

// A Segment represents a Mach-O 32-bit or 64-bit load segment command.
type Segment struct {
	SegmentHeader
	LoadBytes

	sections []*types.Section

	// Embed ReaderAt for ReadAt method.
	// Do not embed SectionReader directly
	// to avoid having Read and Seek.
	// If a client wants Read and Seek it must use
	// Open() to avoid fighting over the seek offset
	// with other clients.
	io.ReaderAt
	sr *io.SectionReader
}

func (s *Segment) Put32(b []byte, o binary.ByteOrder) int {
	o.PutUint32(b[0*4:], uint32(s.LoadCmd))
	o.PutUint32(b[1*4:], s.Len)
	types.PutAtMost16Bytes(b[2*4:], s.Name)
	o.PutUint32(b[6*4:], uint32(s.Addr))
	o.PutUint32(b[7*4:], uint32(s.Memsz))
	o.PutUint32(b[8*4:], uint32(s.Offset))
	o.PutUint32(b[9*4:], uint32(s.Filesz))
	o.PutUint32(b[10*4:], uint32(s.Maxprot))
	o.PutUint32(b[11*4:], uint32(s.Prot))
	o.PutUint32(b[12*4:], s.Nsect)
	o.PutUint32(b[13*4:], uint32(s.Flag))
	return 14 * 4
}

func (s *Segment) Put64(b []byte, o binary.ByteOrder) int {
	o.PutUint32(b[0*4:], uint32(s.LoadCmd))
	o.PutUint32(b[1*4:], s.Len)
	types.PutAtMost16Bytes(b[2*4:], s.Name)
	o.PutUint64(b[6*4+0*8:], s.Addr)
	o.PutUint64(b[6*4+1*8:], s.Memsz)
	o.PutUint64(b[6*4+2*8:], s.Offset)
	o.PutUint64(b[6*4+3*8:], s.Filesz)
	o.PutUint32(b[6*4+4*8:], uint32(s.Maxprot))
	o.PutUint32(b[7*4+4*8:], uint32(s.Prot))
	o.PutUint32(b[8*4+4*8:], s.Nsect)
	o.PutUint32(b[9*4+4*8:], uint32(s.Flag))
	return 10*4 + 4*8
}

func (s *Segment) LessThan(o *Segment) bool {
	return s.Addr < o.Addr
}

func (s *Segment) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	var name [16]byte
	copy(name[:], s.Name)

	switch s.Command() {
	case types.LC_SEGMENT:
		if err := binary.Write(buf, o, types.Segment32{
			LoadCmd: s.LoadCmd,        //              /* LC_SEGMENT */
			Len:     s.Len,            // uint32       /* includes sizeof section_64 structs */
			Name:    name,             // [16]byte     /* segment name */
			Addr:    uint32(s.Addr),   // uint32       /* memory address of this segment */
			Memsz:   uint32(s.Memsz),  // uint32       /* memory size of this segment */
			Offset:  uint32(s.Offset), // uint32       /* file offset of this segment */
			Filesz:  uint32(s.Filesz), // uint32       /* amount to map from the file */
			Maxprot: s.Maxprot,        // VmProtection /* maximum VM protection */
			Prot:    s.Prot,           // VmProtection /* initial VM protection */
			Nsect:   s.Nsect,          // uint32       /* number of sections in segment */
			Flag:    s.Flag,           // SegFlag      /* flags */
		}); err != nil {
			return fmt.Errorf("failed to write LC_SEGMENT to buffer: %v", err)
		}
	case types.LC_SEGMENT_64:
		if err := binary.Write(buf, o, types.Segment64{
			LoadCmd: s.LoadCmd, //              /* LC_SEGMENT_64 */
			Len:     s.Len,     // uint32       /* includes sizeof section_64 structs */
			Name:    name,      // [16]byte     /* segment name */
			Addr:    s.Addr,    // uint64       /* memory address of this segment */
			Memsz:   s.Memsz,   // uint64       /* memory size of this segment */
			Offset:  s.Offset,  // uint64       /* file offset of this segment */
			Filesz:  s.Filesz,  // uint64       /* amount to map from the file */
			Maxprot: s.Maxprot, // VmProtection /* maximum VM protection */
			Prot:    s.Prot,    // VmProtection /* initial VM protection */
			Nsect:   s.Nsect,   // uint32       /* number of sections in segment */
			Flag:    s.Flag,    // SegFlag      /* flags */
		}); err != nil {
			return fmt.Errorf("failed to write LC_SEGMENT to buffer: %v", err)
		}
	default:
		return fmt.Errorf("found unknown segment command: %s", s.Command().String())
	}

	return nil
}

// Data reads and returns the contents of the segment.
func (s *Segment) Data() ([]byte, error) {
	return saferio.ReadDataAt(s.sr, s.Filesz, 0)
}

// Open returns a new ReadSeeker reading the segment.
func (s *Segment) Open() io.ReadSeeker { return io.NewSectionReader(s.sr, 0, 1<<63-1) }

// UncompressedSize returns the size of the segment with its sections uncompressed, ignoring
// its offset within the file.  The returned size is rounded up to the power of two in align.
func (s *Segment) UncompressedSize(t *FileTOC, align uint64) uint64 {
	sz := uint64(0)
	for j := uint32(0); j < s.Nsect; j++ {
		c := t.Sections[j+s.Firstsect]
		sz += c.UncompressedSize()
	}
	return (sz + align - 1) & uint64(-int64(align))
}

func (s *Segment) Copy() *Segment {
	r := &Segment{SegmentHeader: s.SegmentHeader}
	return r
}
func (s *Segment) CopyZeroed() *Segment {
	r := s.Copy()
	r.Filesz = 0
	r.Offset = 0
	r.Nsect = 0
	r.Firstsect = 0
	if s.Command() == types.LC_SEGMENT_64 {
		r.Len = uint32(unsafe.Sizeof(types.Segment64{}))
	} else {
		r.Len = uint32(unsafe.Sizeof(types.Segment32{}))
	}
	return r
}
func (s *Segment) LoadSize() uint32 {
	if s.Command() == types.LC_SEGMENT_64 {
		return uint32(unsafe.Sizeof(types.Segment64{})) + uint32(s.Nsect)*uint32(unsafe.Sizeof(types.Section64{}))
	}
	return uint32(unsafe.Sizeof(types.Segment32{})) + uint32(s.Nsect)*uint32(unsafe.Sizeof(types.Section32{}))
}

func (s *Segment) String() string {
	return fmt.Sprintf("%s sz=0x%08x off=0x%08x-0x%08x addr=0x%09x-0x%09x %s/%s   %-18s%s",
		s.Command(),
		s.Filesz,
		s.Offset,
		s.Offset+s.Filesz,
		s.Addr,
		s.Addr+s.Memsz,
		s.Prot,
		s.Maxprot,
		s.Name,
		s.Flag)
}

func (s *Segment) MarshalJSON() ([]byte, error) {
	return json.Marshal(&struct {
		LoadCmd  string           `json:"load_cmd"`
		Len      uint32           `json:"len,omitempty"`
		Name     string           `json:"name,omitempty"`
		Addr     uint64           `json:"addr,omitempty"`
		Memsz    uint64           `json:"memsz,omitempty"`
		Offset   uint64           `json:"offset,omitempty"`
		Filesz   uint64           `json:"filesz,omitempty"`
		Maxprot  string           `json:"maxprot,omitempty"`
		Prot     string           `json:"prot,omitempty"`
		Nsect    uint32           `json:"nsect,omitempty"`
		Flags    []string         `json:"flags,omitempty"`
		Sections []*types.Section `json:"sections,omitempty"`
	}{
		LoadCmd:  s.LoadCmd.String(),
		Len:      s.Len,
		Name:     s.Name,
		Addr:     s.Addr,
		Memsz:    s.Memsz,
		Offset:   s.Offset,
		Filesz:   s.Filesz,
		Maxprot:  s.Maxprot.String(),
		Prot:     s.Prot.String(),
		Nsect:    s.Nsect,
		Flags:    s.Flag.List(),
		Sections: s.sections,
	})
}

type Segments []*Segment

func (v Segments) Len() int {
	return len(v)
}

func (v Segments) Less(i, j int) bool {
	return v[i].LessThan(v[j])
}

func (v Segments) Swap(i, j int) {
	v[i], v[j] = v[j], v[i]
}

/*******************************************************************************
 * LC_SYMTAB
 *******************************************************************************/

// A Symtab represents a Mach-O LC_SYMTAB command.
type Symtab struct {
	LoadBytes
	types.SymtabCmd
	Syms []Symbol
}

func (s *Symtab) LoadSize() uint32 {
	return uint32(binary.Size(s.SymtabCmd))
}
func (s *Symtab) Put(b []byte, o binary.ByteOrder) int {
	o.PutUint32(b[0*4:], uint32(s.LoadCmd))
	o.PutUint32(b[1*4:], s.Len)
	o.PutUint32(b[2*4:], s.Symoff)
	o.PutUint32(b[3*4:], s.Nsyms)
	o.PutUint32(b[4*4:], s.Stroff)
	o.PutUint32(b[5*4:], s.Strsize)
	return 6 * 4
}
func (s *Symtab) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, s.SymtabCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", s.Command(), err)
	}
	return nil
}
func (s *Symtab) Search(name string) (*Symbol, error) {
	for _, sym := range s.Syms {
		if sym.Name == name {
			return &sym, nil
		}
	}
	return nil, fmt.Errorf("%s not found in symtab", name)
}
func (s *Symtab) String() string {
	if s.Nsyms == 0 && s.Strsize == 0 {
		return "Symbols stripped"
	}
	return fmt.Sprintf("Symbol offset=0x%08X, Num Syms: %d, String offset=0x%08X-0x%08X", s.Symoff, s.Nsyms, s.Stroff, s.Stroff+s.Strsize)
}
func (s *Symtab) MarshalJSON() ([]byte, error) {
	return json.Marshal(&struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"len,omitempty"`
		Symoff  uint32 `json:"symoff,omitempty"`
		Nsyms   uint32 `json:"nsyms,omitempty"`
		Stroff  uint32 `json:"stroff,omitempty"`
		Strsize uint32 `json:"strsize,omitempty"`
		Count   int    `json:"count,omitempty"`
	}{
		LoadCmd: s.LoadCmd.String(),
		Len:     s.Len,
		Symoff:  s.Symoff,
		Nsyms:   s.Nsyms,
		Stroff:  s.Stroff,
		Strsize: s.Strsize,
		Count:   len(s.Syms),
	})
}

// A Symbol is a Mach-O 32-bit or 64-bit symbol table entry.
type Symbol struct {
	Name         string
	IndirectName string
	Type         types.NType
	Sect         uint8
	Desc         types.NDescType
	Value        uint64
	bindAddend   int64
}

func (s Symbol) GetType(m *File) string {
	var typ string

	if s.Type.IsUndefinedSym() {
		if s.Value != 0 {
			typ += "(common)  "
			if s.Desc.GetCommAlign() != 0 {
				typ += fmt.Sprintf("(alignment 2^%d)", s.Desc.GetCommAlign())
			}
		} else {
			if s.Type.IsPreboundUndefinedSym() {
				typ += "(prebound  "
			} else {
				typ += "("
			}
			if s.Desc.IsUndefinedLazy() {
				typ += "undefined [lazy bound]) "
			} else if s.Desc.IsPrivateUndefinedLazy() {
				typ += "undefined [private lazy bound]) "
			} else if s.Desc.IsPrivateUndefinedNonLazy() {
				typ += "undefined [private]) "
			} else {
				typ += "undefined) "
			}
		}
	} else if s.Type.IsAbsoluteSym() {
		typ += "(absolute) "
	} else if s.Type.IsIndirectSym() {
		typ += "(indirect) "
	} else if s.Type.IsDefinedInSection() {
		if s.Sect != types.NO_SECT && int(s.Sect) <= len(m.Sections) {
			typ += fmt.Sprintf("(%s,%s) ", m.Sections[s.Sect-1].Seg, m.Sections[s.Sect-1].Name)
		}
	} else if s.Type.IsDebugSym() {
		typ += "(debug) "
	} else {
		typ += "(?) "
	}

	if s.Type.IsExternalSym() {
		if s.Desc.IsReferencedDynamically() {
			typ += "[referenced dynamically] "
		}
		if s.Type.IsPrivateExternalSym() {
			if s.Desc.IsWeakDefintion() {
				typ += "weak private external "
			} else {
				typ += "private external "
			}
		} else {
			if s.Desc.IsWeakReferenced() || s.Desc.IsWeakDefintion() {
				if s.Desc.IsWeakDefintionOrReferenced() {
					typ += "weak external automatically hidden "
				} else {
					typ += "weak external "
				}
			} else {
				typ += "external "
			}
		}
	} else {
		if s.Type.IsPrivateExternalSym() {
			typ += "non-external (was a private external) "
		} else {
			typ += "private "
		}
	}

	if m.Type == types.MH_OBJECT {
		if s.Desc.IsNoDeadStrip() {
			typ += "[no dead strip] "
		}
		if !s.Type.IsUndefinedSym() && s.Desc.IsSymbolResolver() {
			typ += "[symbol resolver] "
		}
		if !s.Type.IsUndefinedSym() && s.Desc.IsAltEntry() {
			typ += "[alt entry] "
		}
		if !s.Type.IsUndefinedSym() && s.Desc.IsColdFunc() {
			typ += "[cold func] "
		}
	}

	if s.Desc.IsArmThumbDefintion() {
		typ += "[Thumb] "
	}

	if s.Type.IsIndirectSym() {
		if s.IndirectName != "" {
			typ += fmt.Sprintf("(for %s) ", s.IndirectName)
		}
	}

	return strings.TrimSpace(typ)
}
func (s Symbol) GetLib(m *File) string {
	if (m.Flags.TwoLevel() && s.Type.IsUndefinedSym() && s.Value == 0) || s.Type.IsPreboundUndefinedSym() {
		if s.Desc.GetLibraryOrdinal() > types.SELF_LIBRARY_ORDINAL {
			switch s.Desc.GetLibraryOrdinal() {
			case types.EXECUTABLE_ORDINAL:
				return " (from executable)"
			case types.DYNAMIC_LOOKUP_ORDINAL:
				return " (dynamically looked up)"
			default:
				if s.Desc.GetLibraryOrdinal() <= uint16(len(m.ImportedLibraries())) {
					return fmt.Sprintf(" (from %s)", filepath.Base(m.ImportedLibraries()[s.Desc.GetLibraryOrdinal()-1]))
				} else {
					return fmt.Sprintf(" (from bad library ordinal %d)", s.Desc.GetLibraryOrdinal())
				}
			}
		}
	}
	return ""
}
func (s Symbol) String(m *File) string {
	return fmt.Sprintf("0x%016X\t%s\t%s%s", s.Value, s.GetType(m), s.Name, s.GetLib(m))
}
func (s *Symbol) MarshalJSON() ([]byte, error) {
	return json.Marshal(&struct {
		Name         string `json:"name"`
		IndirectName string `json:"indirect_name,omitempty"`
		Type         string `json:"type"`
		Sect         uint8  `json:"sect"`
		Desc         string `json:"desc"`
		Value        uint64 `json:"value"`
	}{
		Name:         s.Name,
		IndirectName: s.IndirectName,
		Type:         s.Type.String(fmt.Sprintf("sect_num=%d", s.Sect)),
		Sect:         s.Sect,
		Desc:         s.Desc.String(),
		Value:        s.Value,
	})
}

/*******************************************************************************
 * LC_SYMSEG - link-edit gdb symbol table info (obsolete)
 *******************************************************************************/

// A SymSeg represents a Mach-O LC_SYMSEG command.
type SymSeg struct {
	LoadBytes
	types.SymsegCmd
}

func (s *SymSeg) LoadSize() uint32 {
	return uint32(binary.Size(s.SymsegCmd))
}
func (s *SymSeg) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, s.SymsegCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", s.Command(), err)
	}
	return nil
}
func (s *SymSeg) String() string {
	return fmt.Sprintf("offset=0x%08x-0x%08x size=%5d", s.Offset, s.Offset+s.Size, s.Size)
}
func (s *SymSeg) MarshalJSON() ([]byte, error) {
	return json.Marshal(&struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"len,omitempty"`
		Offset  uint32 `json:"offset,omitempty"`
		Size    uint32 `json:"size,omitempty"`
	}{
		LoadCmd: s.LoadCmd.String(),
		Len:     s.Len,
		Offset:  s.Offset,
		Size:    s.Size,
	})
}

/*******************************************************************************
 * LC_THREAD
 *******************************************************************************/

// A Thread represents a Mach-O LC_THREAD command.
type Thread struct {
	LoadBytes
	types.ThreadCmd
	bo      binary.ByteOrder
	IsArm   bool
	Threads []types.ThreadState
}

func (t *Thread) LoadSize() uint32 {
	size := uint32(binary.Size(t.ThreadCmd))
	for _, thread := range t.Threads {
		size += 8 + uint32(len(thread.Data)) // flavor, count, and state bytes
	}
	return size
}
func (t *Thread) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, t.ThreadCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", t.Command(), err)
	}
	for _, thread := range t.Threads {
		if err := binary.Write(buf, o, thread.Flavor); err != nil {
			return fmt.Errorf("failed to write thread_state flavor to %s buffer: %v", t.Command(), err)
		}
		if err := binary.Write(buf, o, thread.Count); err != nil {
			return fmt.Errorf("failed to write thread_state count to %s buffer: %v", t.Command(), err)
		}
		if err := binary.Write(buf, o, thread.Data[:]); err != nil {
			return fmt.Errorf("failed to write thread_state data to %s buffer: %v", t.Command(), err)
		}
	}
	return nil
}
func (t *Thread) String() string {
	regPadding := 9
	padding := strings.Repeat(" ", 7)
	var out []string
	for _, thread := range t.Threads {
		var flavor any
		if t.IsArm {
			flavor = types.ArmThreadFlavor(thread.Flavor)
		} else {
			flavor = types.X86ThreadFlavor(thread.Flavor)
		}
		switch flavor {
		case types.X86_THREAD_STATE32:
			var regs Regs386
			if err := binary.Read(bytes.NewReader(thread.Data), t.bo, &regs); err == nil {
				out = append(out, fmt.Sprintf("%s%s:\n%s", padding, flavor, regs.String(regPadding)))
			}
		case types.X86_THREAD_STATE64:
			var regs RegsAMD64
			if err := binary.Read(bytes.NewReader(thread.Data), t.bo, &regs); err == nil {
				out = append(out, fmt.Sprintf("%s%s:\n%s", padding, flavor, regs.String(regPadding)))
			}
		case types.ARM_THREAD_STATE32:
			var regs RegsARM
			if err := binary.Read(bytes.NewReader(thread.Data), t.bo, &regs); err == nil {
				if regs.OnlyEntry() {
					out = append(out, fmt.Sprintf("%s%s Entry: %#08x", padding, flavor, regs.PC))
				} else {
					out = append(out, fmt.Sprintf("%s%s:\n%s", padding, flavor, regs.String(regPadding)))
				}
				out = append(out, fmt.Sprintf("%s%s:\n%s", padding, flavor, regs.String(regPadding)))
			}
		case types.ARM_THREAD_STATE64:
			var regs RegsARM64
			if err := binary.Read(bytes.NewReader(thread.Data), t.bo, &regs); err == nil {
				if regs.OnlyEntry() {
					out = append(out, fmt.Sprintf("%s%s Entry: %#016x", padding, flavor, regs.PC))
				} else {
					out = append(out, fmt.Sprintf("%s%s:\n%s", padding, flavor, regs.String(regPadding)))
				}
			}
		case types.ARM_EXCEPTION_STATE:
			var regs ArmExceptionState
			if err := binary.Read(bytes.NewReader(thread.Data), t.bo, &regs); err == nil {
				out = append(out, fmt.Sprintf("%s%s:\n%s", padding, flavor, regs.String(regPadding)))
			}
		case types.ARM_EXCEPTION_STATE64:
			var regs ArmExceptionState64
			if err := binary.Read(bytes.NewReader(thread.Data), t.bo, &regs); err == nil {
				out = append(out, fmt.Sprintf("%s%s:\n%s", padding, flavor, regs.String(regPadding)))
			}
		default:
			out = append(out, fmt.Sprintf("%s%s", padding, flavor))
		}
	}
	return fmt.Sprintf("Threads: %d\n%s", len(t.Threads), strings.Join(out, "\n"))
}
func (t *Thread) MarshalJSON() ([]byte, error) {
	return json.Marshal(&struct {
		LoadCmd string              `json:"load_cmd"`
		Len     uint32              `json:"len,omitempty"`
		Threads []types.ThreadState `json:"threads,omitempty"`
	}{
		LoadCmd: t.LoadCmd.String(),
		Len:     t.Len,
		Threads: t.Threads,
	})
}

/*******************************************************************************
 * LC_UNIXTHREAD
 *******************************************************************************/

// A UnixThread represents a Mach-O LC_UNIXTHREAD command.
type UnixThread struct {
	Thread
}

/*******************************************************************************
 * LC_LOADFVMLIB - load a specified fixed VM shared library
 *******************************************************************************/

// A LoadFvmlib represents a Mach-O LC_LOADFVMLIB command.
type LoadFvmlib struct {
	LoadBytes
	types.LoadFvmLibCmd
	Name string
}

func (l *LoadFvmlib) LoadSize() uint32 {
	return pointerAlign(uint32(binary.Size(l.LoadFvmLibCmd) + len(l.Name) + 1))
}
func (l *LoadFvmlib) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, l.LoadFvmLibCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	if _, err := buf.WriteString(l.Name + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to %s buffer: %v", l.Name, l.Command(), err)
	}
	return padLoadCommand(buf, start, l.Command(), l.Len)
}
func (l *LoadFvmlib) String() string {
	return fmt.Sprintf("%s (%s), Header Addr: %#08x", l.Name, l.MinorVersion, l.HeaderAddr)
}
func (l *LoadFvmlib) MarshalJSON() ([]byte, error) {
	return json.Marshal(&struct {
		LoadCmd       string `json:"load_cmd"`
		Len           uint32 `json:"len,omitempty"`
		Name          string `json:"name,omitempty"`
		MinorVersion  string `json:"minor_version,omitempty"`
		HeaderAddress uint32 `json:"header_addr,omitempty"`
	}{
		LoadCmd:       l.LoadCmd.String(),
		Len:           l.Len,
		Name:          l.Name,
		MinorVersion:  l.MinorVersion.String(),
		HeaderAddress: l.HeaderAddr,
	})
}

/*******************************************************************************
 * LC_IDFVMLIB - fixed VM shared library identification
 *******************************************************************************/

// A IDFvmlib represents a Mach-O LC_IDFVMLIB command.
type IDFvmlib struct {
	LoadFvmlib
}

/*******************************************************************************
 * LC_IDENT - object identification info (obsolete)
 *******************************************************************************/

// A Ident represents a Mach-O LC_IDENT command.
type Ident struct {
	LoadBytes
	types.IdentCmd
	StrTable []string
}

func (i *Ident) LoadSize() uint32 {
	sz := uint32(binary.Size(i.IdentCmd))
	for _, str := range i.StrTable {
		sz += uint32(len(str) + 1)
	}
	if (sz % 4) != 0 {
		sz += 4 - (sz % 4)
	}
	return sz
}
func (i *Ident) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, i.IdentCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", i.Command(), err)
	}
	for _, str := range i.StrTable {
		if _, err := buf.WriteString(str + "\x00"); err != nil {
			return fmt.Errorf("failed to write %s to %s buffer: %v", str, i.Command(), err)
		}
	}
	return padLoadCommand(buf, start, i.Command(), i.Len)
}
func (i *Ident) String() string {
	return fmt.Sprintf("str_count=%d", len(i.StrTable))
}
func (i *Ident) MarshalJSON() ([]byte, error) {
	return json.Marshal(&struct {
		LoadCmd string   `json:"load_cmd"`
		Len     uint32   `json:"len,omitempty"`
		Strings []string `json:"strings,omitempty"`
	}{
		LoadCmd: i.LoadCmd.String(),
		Len:     i.Len,
		Strings: i.StrTable,
	})
}

/*******************************************************************************
 * LC_FVMFILE - fixed VM file inclusion (internal use)
 *******************************************************************************/

// A FvmFile represents a Mach-O LC_FVMFILE command.
type FvmFile struct {
	LoadBytes
	types.FvmFileCmd
	Name string
}

func (l *FvmFile) LoadSize() uint32 {
	return pointerAlign(uint32(binary.Size(l.FvmFileCmd) + len(l.Name) + 1))
}
func (l *FvmFile) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, l.FvmFileCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	if _, err := buf.WriteString(l.Name + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to %s buffer: %v", l.Name, l.Command(), err)
	}
	return padLoadCommand(buf, start, l.Command(), l.Len)
}
func (l *FvmFile) String() string {
	return fmt.Sprintf("%s, Header Addr: %#08x", l.Name, l.HeaderAddr)
}
func (l *FvmFile) MarshalJSON() ([]byte, error) {
	return json.Marshal(&struct {
		LoadCmd       string `json:"load_cmd"`
		Len           uint32 `json:"len,omitempty"`
		Name          string `json:"name,omitempty"`
		HeaderAddress uint32 `json:"header_addr,omitempty"`
	}{
		LoadCmd:       l.LoadCmd.String(),
		Len:           l.Len,
		Name:          l.Name,
		HeaderAddress: l.HeaderAddr,
	})
}

/*******************************************************************************
 * LC_PREPAGE - prepage command (internal use)
 *******************************************************************************/

// A Prepage represents a Mach-O LC_PREPAGE command.
type Prepage struct {
	LoadBytes
	types.PrePageCmd
}

func (c *Prepage) LoadSize() uint32 {
	return uint32(binary.Size(c.PrePageCmd))
}
func (c *Prepage) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, c.PrePageCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", c.Command(), err)
	}
	return nil
}
func (c *Prepage) String() string {
	return fmt.Sprintf("size=%d", c.Len)
}
func (c *Prepage) MarshalJSON() ([]byte, error) {
	return json.Marshal(&struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"len,omitempty"`
	}{
		LoadCmd: c.LoadCmd.String(),
		Len:     c.Len,
	})
}

/*******************************************************************************
 * LC_DYSYMTAB
 *******************************************************************************/

// A Dysymtab represents a Mach-O LC_DYSYMTAB command.
type Dysymtab struct {
	LoadBytes
	types.DysymtabCmd
	IndirectSyms []uint32 // indices into Symtab.Syms
}

func (d *Dysymtab) LoadSize() uint32 {
	return uint32(binary.Size(d.DysymtabCmd))
}
func (d *Dysymtab) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, d.DysymtabCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", d.Command(), err)
	}
	return nil
}
func (d *Dysymtab) String() string {
	var tocStr, modStr, extSymStr, indirSymStr, extRelStr, locRelStr string
	if d.Ntoc == 0 {
		tocStr = "No"
	} else {
		tocStr = fmt.Sprintf("%d at 0x%08x", d.Ntoc, d.Tocoffset)
	}
	if d.Nmodtab == 0 {
		modStr = "No"
	} else {
		modStr = fmt.Sprintf("%d at 0x%08x", d.Nmodtab, d.Modtaboff)
	}
	if d.Nextrefsyms == 0 {
		extSymStr = "None"
	} else {
		extSymStr = fmt.Sprintf("%d at 0x%08x", d.Nextrefsyms, d.Extrefsymoff)
	}
	if d.Nindirectsyms == 0 {
		indirSymStr = "None"
	} else {
		indirSymStr = fmt.Sprintf("%d at 0x%08x", d.Nindirectsyms, d.Indirectsymoff)
	}
	if d.Nextrel == 0 {
		extRelStr = "None"
	} else {
		extRelStr = fmt.Sprintf("%d at 0x%08x", d.Nextrel, d.Extreloff)
	}
	if d.Nlocrel == 0 {
		locRelStr = "None"
	} else {
		locRelStr = fmt.Sprintf("%d at 0x%08x", d.Nlocrel, d.Locreloff)
	}
	return fmt.Sprintf(
		"\n"+
			"\t             Local Syms: %d at %d\n"+
			"\t          External Syms: %d at %d\n"+
			"\t         Undefined Syms: %d at %d\n"+
			"\t                    TOC: %s\n"+
			"\t                 Modtab: %s\n"+
			"\tExternal symtab Entries: %s\n"+
			"\tIndirect symtab Entries: %s\n"+
			"\t External Reloc Entries: %s\n"+
			"\t    Local Reloc Entries: %s",
		d.Nlocalsym, d.Ilocalsym,
		d.Nextdefsym, d.Iextdefsym,
		d.Nundefsym, d.Iundefsym,
		tocStr,
		modStr,
		extSymStr,
		indirSymStr,
		extRelStr,
		locRelStr)
}
func (d *Dysymtab) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd        string `json:"load_cmd"`
		Len            uint32 `json:"length"`
		Ilocalsym      uint32 `json:"ilocalsym"`
		Nlocalsym      uint32 `json:"nlocalsym"`
		Iextdefsym     uint32 `json:"iextdefsym"`
		Nextdefsym     uint32 `json:"nextdefsym"`
		Iundefsym      uint32 `json:"iundefsym"`
		Nundefsym      uint32 `json:"nundefsym"`
		Tocoffset      uint32 `json:"tocoffset"`
		Ntoc           uint32 `json:"ntoc"`
		Modtaboff      uint32 `json:"modtaboff"`
		Nmodtab        uint32 `json:"nmodtab"`
		Extrefsymoff   uint32 `json:"extrefsymoff"`
		Nextrefsyms    uint32 `json:"nextrefsyms"`
		Indirectsymoff uint32 `json:"indirectsymoff"`
		Nindirectsyms  uint32 `json:"nindirectsyms"`
		Extreloff      uint32 `json:"extreloff"`
		Nextrel        uint32 `json:"nextrel"`
		Locreloff      uint32 `json:"locreloff"`
		Nlocrel        uint32 `json:"nlocrel"`
	}{
		LoadCmd:        d.Command().String(),
		Len:            d.LoadSize(),
		Ilocalsym:      d.Ilocalsym,
		Nlocalsym:      d.Nlocalsym,
		Iextdefsym:     d.Iextdefsym,
		Nextdefsym:     d.Nextdefsym,
		Iundefsym:      d.Iundefsym,
		Nundefsym:      d.Nundefsym,
		Tocoffset:      d.Tocoffset,
		Ntoc:           d.Ntoc,
		Modtaboff:      d.Modtaboff,
		Nmodtab:        d.Nmodtab,
		Extrefsymoff:   d.Extrefsymoff,
		Nextrefsyms:    d.Nextrefsyms,
		Indirectsymoff: d.Indirectsymoff,
		Nindirectsyms:  d.Nindirectsyms,
		Extreloff:      d.Extreloff,
		Nextrel:        d.Nextrel,
		Locreloff:      d.Locreloff,
		Nlocrel:        d.Nlocrel,
	})
}

/*******************************************************************************
 * LC_LOAD_DYLIB
 *******************************************************************************/

// A LoadDylib represents a Mach-O LC_LOAD_DYLIB command.
type LoadDylib struct {
	Dylib
}

/*******************************************************************************
 * LC_ID_DYLIB
 *******************************************************************************/

// A IDDylib represents a Mach-O LC_ID_DYLIB command.
type IDDylib struct {
	Dylib
}

/*******************************************************************************
 * LC_LOAD_DYLINKER
 *******************************************************************************/

// A LoadDylinker represents a Mach-O LC_LOAD_DYLINKER command.
type LoadDylinker struct {
	Dylinker
}

/*******************************************************************************
 * LC_ID_DYLINKER
 *******************************************************************************/

// DylinkerID represents a Mach-O LC_ID_DYLINKER command.
type DylinkerID struct {
	Dylinker
}

/*******************************************************************************
 * LC_PREBOUND_DYLIB - modules prebound for a dynamically linked shared library
 *******************************************************************************/

// PreboundDylib represents a Mach-O LC_PREBOUND_DYLIB command.
type PreboundDylib struct {
	LoadBytes
	types.PreboundDylibCmd
	Name                   string
	LinkedModulesBitVector string
}

// LoadSize returns the required command size. An unrepresentable layout returns
// the largest uint32; Write reports the layout error without allocating it.
func (d *PreboundDylib) LoadSize() uint32 {
	_, size, err := d.layout()
	if err != nil {
		return ^uint32(0)
	}
	return size
}

func (d *PreboundDylib) layout() (types.PreboundDylibCmd, uint32, error) {
	cmd := d.PreboundDylibCmd
	if cmd.LoadCmd == 0 {
		cmd.LoadCmd = types.LC_PREBOUND_DYLIB
	}
	if cmd.NameOffset == 0 {
		cmd.NameOffset = uint32(binary.Size(cmd))
	}
	nameEnd := uint64(cmd.NameOffset) + uint64(len(d.Name)) + 1
	if cmd.LinkedModulesOffset == 0 && len(d.LinkedModulesBitVector) != 0 {
		if nameEnd > uint64(^uint32(0)) {
			return cmd, 0, fmt.Errorf("%s name offset overflows", cmd.LoadCmd)
		}
		cmd.LinkedModulesOffset = uint32(nameEnd)
	}
	modulesEnd := uint64(cmd.LinkedModulesOffset) + uint64(len(d.LinkedModulesBitVector))
	size := max(uint64(binary.Size(cmd)), nameEnd, modulesEnd)
	if size > uint64(^uint32(0))-7 {
		return cmd, 0, fmt.Errorf("%s size exceeds Mach-O limits", cmd.LoadCmd)
	}
	alignedSize := pointerAlign(uint32(size))
	if cmd.Len == 0 {
		cmd.Len = alignedSize
	}
	return cmd, alignedSize, nil
}

func preboundDylibRangeValid(start, size, header, limit uint64) bool {
	return start >= header && start <= limit && size <= limit-start
}

func (d *PreboundDylib) validateLayout(cmd types.PreboundDylibCmd) error {
	header, limit := uint64(binary.Size(cmd)), uint64(cmd.Len)
	nameStart, modulesStart := uint64(cmd.NameOffset), uint64(cmd.LinkedModulesOffset)
	nameSize := uint64(len(d.Name)) + 1
	modulesSize := (uint64(cmd.NumModules) + 7) / 8
	if !preboundDylibRangeValid(nameStart, nameSize, header, limit) {
		return fmt.Errorf("invalid name range in %s", cmd.LoadCmd)
	}
	if modulesSize != uint64(len(d.LinkedModulesBitVector)) {
		return fmt.Errorf("invalid module bitmap size in %s", cmd.LoadCmd)
	}
	if modulesSize == 0 {
		if modulesStart <= limit {
			return nil
		}
		return fmt.Errorf("invalid empty module bitmap in %s", cmd.LoadCmd)
	}
	if !preboundDylibRangeValid(modulesStart, modulesSize, header, limit) {
		return fmt.Errorf("invalid module bitmap range in %s", cmd.LoadCmd)
	}
	overlap := nameStart < modulesStart+modulesSize && modulesStart < nameStart+nameSize
	if overlap {
		return fmt.Errorf("overlapping name and module bitmap in %s", cmd.LoadCmd)
	}
	return nil
}
func (d *PreboundDylib) Put(b []byte, o binary.ByteOrder) int {
	o.PutUint32(b[0*4:], uint32(d.LoadCmd))
	o.PutUint32(b[1*4:], d.Len)
	o.PutUint32(b[2*4:], d.NameOffset)
	o.PutUint32(b[3*4:], d.NumModules)
	o.PutUint32(b[4*4:], d.LinkedModulesOffset)
	return 5 * binary.Size(uint32(0))
}
func (d *PreboundDylib) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	cmd, _, err := d.layout()
	if err != nil {
		return err
	}
	if err := d.validateLayout(cmd); err != nil {
		return err
	}
	if uint64(cmd.Len) > uint64(^uint(0)>>1) {
		return fmt.Errorf("%s cmdsize %d exceeds buffer limits", cmd.LoadCmd, cmd.Len)
	}
	data := make([]byte, int(cmd.Len))
	normalized := *d
	normalized.PreboundDylibCmd = cmd
	normalized.Put(data, o)
	copy(data[cmd.NameOffset:], d.Name)
	copy(data[cmd.LinkedModulesOffset:], d.LinkedModulesBitVector)
	_, err = buf.Write(data)
	return err
}
func (d *PreboundDylib) String() string {
	return fmt.Sprintf("%s, NumModules=%d, LinkedModulesBitVector=%v", d.Name, d.NumModules, []byte(d.LinkedModulesBitVector))
}
func (d *PreboundDylib) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd                string `json:"load_cmd"`
		Len                    uint32 `json:"length"`
		Name                   string `json:"name"`
		NumModules             uint32 `json:"num_modules"`
		LinkedModulesBitVector string `json:"linked_modules"`
	}{
		LoadCmd:                d.Command().String(),
		Len:                    d.Len,
		Name:                   d.Name,
		NumModules:             d.NumModules,
		LinkedModulesBitVector: d.LinkedModulesBitVector,
	})
}

/*******************************************************************************
 * LC_ROUTINES - image routines
 *******************************************************************************/

// A Routines is a Mach-O LC_ROUTINES command.
type Routines struct {
	LoadBytes
	types.RoutinesCmd
}

func (l *Routines) LoadSize() uint32 {
	return uint32(binary.Size(l.RoutinesCmd))
}
func (l *Routines) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.RoutinesCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	return nil
}
func (l *Routines) String() string {
	return fmt.Sprintf("Address: %#08x, Module: %d", l.InitAddress, l.InitModule)
}
func (l *Routines) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd     string `json:"load_cmd"`
		Len         uint32 `json:"length"`
		InitAddress uint32 `json:"init_address"`
		InitModule  uint32 `json:"init_module"`
	}{
		LoadCmd:     l.Command().String(),
		Len:         l.Len,
		InitAddress: l.InitAddress,
		InitModule:  l.InitModule,
	})
}

/*******************************************************************************
 * LC_SUB_FRAMEWORK
 *******************************************************************************/

// A SubFramework is a Mach-O LC_SUB_FRAMEWORK command.
type SubFramework struct {
	LoadBytes
	types.SubFrameworkCmd
	Framework string
}

func (l *SubFramework) LoadSize() uint32 {
	return pointerAlign(uint32(binary.Size(l.SubFrameworkCmd) + len(l.Framework) + 1))
}
func (l *SubFramework) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, l.SubFrameworkCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	if _, err := buf.WriteString(l.Framework + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to %s buffer: %v", l.Framework, l.Command(), err)
	}
	return padLoadCommand(buf, start, l.Command(), l.Len)
}
func (l *SubFramework) String() string { return l.Framework }
func (l *SubFramework) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd   string `json:"load_cmd"`
		Len       uint32 `json:"length"`
		Framework string `json:"framework"`
	}{
		LoadCmd:   l.Command().String(),
		Len:       l.Len,
		Framework: l.Framework,
	})
}

/*******************************************************************************
 * LC_SUB_UMBRELLA - sub umbrella
 *******************************************************************************/

// A SubUmbrella is a Mach-O LC_SUB_UMBRELLA command.
type SubUmbrella struct {
	LoadBytes
	types.SubUmbrellaCmd
	Umbrella string
}

func (l *SubUmbrella) LoadSize() uint32 {
	return pointerAlign(uint32(binary.Size(l.SubUmbrellaCmd)) + uint32(len(l.Umbrella)) + 1)
}
func (l *SubUmbrella) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, l.SubUmbrellaCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	if _, err := buf.WriteString(l.Umbrella + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to %s buffer: %v", l.Umbrella, l.Command(), err)
	}
	return padLoadCommand(buf, start, l.Command(), l.Len)
}
func (l *SubUmbrella) String() string { return l.Umbrella }
func (l *SubUmbrella) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd  string `json:"load_cmd"`
		Len      uint32 `json:"length"`
		Umbrella string `json:"umbrella"`
	}{
		LoadCmd:  l.Command().String(),
		Len:      l.Len,
		Umbrella: l.Umbrella,
	})
}

/*******************************************************************************
 * LC_SUB_CLIENT
 *******************************************************************************/

// A SubClient is a Mach-O LC_SUB_CLIENT command.
type SubClient struct {
	LoadBytes
	types.SubClientCmd
	Name string
}

func (l *SubClient) LoadSize() uint32 {
	return pointerAlign(uint32(binary.Size(l.SubClientCmd)) + uint32(len(l.Name)) + 1)
}
func (l *SubClient) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, l.SubClientCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	if _, err := buf.WriteString(l.Name + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to %s buffer: %v", l.Name, l.Command(), err)
	}
	return padLoadCommand(buf, start, l.Command(), l.Len)
}
func (l *SubClient) String() string {
	return l.Name
}
func (l *SubClient) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Name    string `json:"name"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Name:    l.Name,
	})
}

/*******************************************************************************
 * LC_SUB_LIBRARY - sub library
 *******************************************************************************/

// A SubLibrary is a Mach-O LC_SUB_LIBRARY command.
type SubLibrary struct {
	LoadBytes
	types.SubLibraryCmd
	Library string
}

func (l *SubLibrary) LoadSize() uint32 {
	return pointerAlign(uint32(binary.Size(l.SubLibraryCmd)) + uint32(len(l.Library)) + 1)
}
func (l *SubLibrary) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, l.SubLibraryCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	if _, err := buf.WriteString(l.Library + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to %s buffer: %v", l.Library, l.Command(), err)
	}
	return padLoadCommand(buf, start, l.Command(), l.Len)
}
func (l *SubLibrary) String() string { return l.Library }
func (l *SubLibrary) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Library string `json:"library"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Library: l.Library,
	})
}

/*******************************************************************************
 * LC_TWOLEVEL_HINTS - two-level namespace lookup hints
 *******************************************************************************/

// A TwolevelHints  is a Mach-O LC_TWOLEVEL_HINTS command.
type TwolevelHints struct {
	LoadBytes
	types.TwolevelHintsCmd
	Hints []types.TwolevelHint
}

func (l *TwolevelHints) LoadSize() uint32 {
	return uint32(binary.Size(l.TwolevelHintsCmd) + binary.Size(l.Hints))
}
func (l *TwolevelHints) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.TwolevelHintsCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	if err := binary.Write(buf, o, l.Hints); err != nil {
		return fmt.Errorf("failed to write hints to %s buffer: %v", l.Command(), err)
	}
	return nil
}
func (l *TwolevelHints) String() string {
	return fmt.Sprintf("Offset: %#08x, Num of Hints: %d", l.Offset, len(l.Hints))
}
func (l *TwolevelHints) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string               `json:"load_cmd"`
		Len     uint32               `json:"length"`
		Offset  uint32               `json:"offset"`
		Hints   []types.TwolevelHint `json:"hints,omitempty"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Offset:  l.Offset,
		Hints:   l.Hints,
	})
}

/*******************************************************************************
 * LC_PREBIND_CKSUM - prebind checksum
 *******************************************************************************/

// A PrebindCheckSum  is a Mach-O LC_PREBIND_CKSUM command.
type PrebindCheckSum struct {
	LoadBytes
	types.PrebindCksumCmd
}

func (l *PrebindCheckSum) LoadSize() uint32 {
	return uint32(binary.Size(l.PrebindCksumCmd))
}
func (l *PrebindCheckSum) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.PrebindCksumCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	return nil
}
func (l *PrebindCheckSum) String() string {
	return fmt.Sprintf("CheckSum: %#08x", l.CheckSum)
}
func (l *PrebindCheckSum) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd  string `json:"load_cmd"`
		Len      uint32 `json:"length"`
		CheckSum uint32 `json:"checksum"`
	}{
		LoadCmd:  l.Command().String(),
		Len:      l.Len,
		CheckSum: l.CheckSum,
	})
}

/*******************************************************************************
 * LC_LOAD_WEAK_DYLIB
 *******************************************************************************/

// A WeakDylib represents a Mach-O LC_LOAD_WEAK_DYLIB command.
type WeakDylib struct {
	Dylib
}

/*******************************************************************************
 * LC_ROUTINES_64
 *******************************************************************************/

// A Routines64 is a Mach-O LC_ROUTINES_64 command.
type Routines64 struct {
	LoadBytes
	types.Routines64Cmd
}

func (l *Routines64) LoadSize() uint32 {
	return uint32(binary.Size(l.Routines64Cmd))
}
func (l *Routines64) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.Routines64Cmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	return nil
}
func (l *Routines64) String() string {
	return fmt.Sprintf("Address: %#016x, Module: %d", l.InitAddress, l.InitModule)
}
func (l *Routines64) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd     string `json:"load_cmd"`
		Len         uint32 `json:"length"`
		InitAddress uint64 `json:"init_address"`
		InitModule  uint64 `json:"init_module"`
	}{
		LoadCmd:     l.Command().String(),
		Len:         l.Len,
		InitAddress: l.InitAddress,
		InitModule:  l.InitModule,
	})
}

/*******************************************************************************
 * LC_UUID
 *******************************************************************************/

// UUID represents a Mach-O LC_UUID command.
type UUID struct {
	LoadBytes
	types.UUIDCmd
}

func (l *UUID) LoadSize() uint32 {
	return uint32(binary.Size(l.UUIDCmd))
}
func (l *UUID) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.UUIDCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	return nil
}
func (l *UUID) String() string {
	return l.UUID.String()
}
func (l *UUID) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		UUID    string `json:"uuid"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		UUID:    l.UUID.String(),
	})
}

/*******************************************************************************
 * LC_RPATH
 *******************************************************************************/

// A Rpath represents a Mach-O LC_RPATH command.
type Rpath struct {
	LoadBytes
	types.RpathCmd
	Path string
}

func (r *Rpath) LoadSize() uint32 {
	return pointerAlign(uint32(binary.Size(r.RpathCmd)) + uint32(len(r.Path)) + 1)
}
func (r *Rpath) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, r.RpathCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", r.Command(), err)
	}
	if _, err := buf.WriteString(r.Path + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to Dylib buffer: %v", r.Path, err)
	}
	return padLoadCommand(buf, start, r.Command(), r.Len)
}
func (r *Rpath) String() string {
	return r.Path
}
func (r *Rpath) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Path    string `json:"path"`
	}{
		LoadCmd: r.Command().String(),
		Len:     r.Len,
		Path:    r.Path,
	})
}

/*******************************************************************************
 * LC_CODE_SIGNATURE
 *******************************************************************************/

// A CodeSignature represents a Mach-O LC_CODE_SIGNATURE command.
type CodeSignature struct {
	LoadBytes
	types.CodeSignatureCmd
	codesign.CodeSignature
}

func (l *CodeSignature) LoadSize() uint32 {
	return uint32(binary.Size(l.CodeSignatureCmd))
}
func (l *CodeSignature) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.CodeSignatureCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	return nil
}
func (l *CodeSignature) String() string { // TODO: add more info
	return fmt.Sprintf("offset=0x%09x size=%#x", l.Offset, l.Size)
}
func (l *CodeSignature) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd       string                  `json:"load_cmd"`
		Len           uint32                  `json:"length"`
		Offset        uint32                  `json:"offset"`
		Size          uint32                  `json:"size"`
		CodeSignature *codesign.CodeSignature `json:"code_signature,omitempty"`
	}{
		LoadCmd:       l.Command().String(),
		Len:           l.Len,
		Offset:        l.Offset,
		Size:          l.Size,
		CodeSignature: &l.CodeSignature,
	})
}

/*******************************************************************************
 * LC_SEGMENT_SPLIT_INFO
 *******************************************************************************/

// A SplitInfo represents a Mach-O LC_SEGMENT_SPLIT_INFO command.
type SplitInfo struct {
	LoadBytes
	types.SegmentSplitInfoCmd
	Version uint8
}

func (l *SplitInfo) LoadSize() uint32 {
	return uint32(binary.Size(l.SegmentSplitInfoCmd))
}
func (l *SplitInfo) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.SegmentSplitInfoCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	return nil
}
func (s *SplitInfo) String() string {
	var version string
	if s.Version == types.DYLD_CACHE_ADJ_V2_FORMAT {
		version = "format=v2"
	} else {
		version = fmt.Sprintf("kind=%#x", s.Version)
	}
	return fmt.Sprintf("offset=0x%08x-0x%08x size=%5d, %s", s.Offset, s.Offset+s.Size, s.Size, version)
}
func (l *SplitInfo) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Offset  uint32 `json:"offset"`
		Size    uint32 `json:"size"`
		Version uint8  `json:"version"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Offset:  l.Offset,
		Size:    l.Size,
		Version: l.Version,
	})
}

/*******************************************************************************
 * LC_REEXPORT_DYLIB
 *******************************************************************************/

// A ReExportDylib represents a Mach-O LC_REEXPORT_DYLIB command.
type ReExportDylib struct {
	Dylib
}

/*******************************************************************************
 * LC_LAZY_LOAD_DYLIB - delay load of dylib until first use
 *******************************************************************************/

// A LazyLoadDylib represents a Mach-O LC_LAZY_LOAD_DYLIB command.
type LazyLoadDylib struct {
	Dylib
}

/*******************************************************************************
 * LC_ENCRYPTION_INFO
 *******************************************************************************/

// A EncryptionInfo represents a Mach-O 32-bit encrypted segment information
type EncryptionInfo struct {
	LoadBytes
	types.EncryptionInfoCmd
}

func (e *EncryptionInfo) LoadSize() uint32 {
	return uint32(binary.Size(e.EncryptionInfoCmd))
}
func (e *EncryptionInfo) Put(b []byte, o binary.ByteOrder) int {
	o.PutUint32(b[0*4:], uint32(e.LoadCmd))
	o.PutUint32(b[1*4:], e.Len)
	o.PutUint32(b[2*4:], e.Offset)
	o.PutUint32(b[3*4:], e.Size)
	o.PutUint32(b[3*4:], uint32(e.CryptID))

	return int(e.Len)
}
func (l *EncryptionInfo) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.EncryptionInfoCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	return nil
}
func (e *EncryptionInfo) String() string {
	if e.CryptID == 0 {
		return fmt.Sprintf("offset=%#x size=%#x (not-encrypted yet)", e.Offset, e.Size)
	}
	return fmt.Sprintf("offset=%#x size=%#x CryptID: %#x", e.Offset, e.Size, e.CryptID)
}
func (l *EncryptionInfo) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Offset  uint32 `json:"offset"`
		Size    uint32 `json:"size"`
		CryptID uint32 `json:"crypt_id"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Offset:  l.Offset,
		Size:    l.Size,
		CryptID: uint32(l.CryptID),
	})
}

/*******************************************************************************
 * LC_DYLD_INFO
 *******************************************************************************/

// A DyldInfo represents a Mach-O LC_DYLD_INFO command.
type DyldInfo struct {
	LoadBytes
	types.DyldInfoCmd
}

func (d *DyldInfo) LoadSize() uint32 {
	return uint32(binary.Size(d.DyldInfoCmd))
}
func (d *DyldInfo) Put(b []byte, o binary.ByteOrder) int {
	o.PutUint32(b[0*4:], uint32(d.LoadCmd))
	o.PutUint32(b[1*4:], d.Len)
	o.PutUint32(b[2*4:], d.RebaseOff)
	o.PutUint32(b[3*4:], d.RebaseSize)
	o.PutUint32(b[4*4:], d.BindOff)
	o.PutUint32(b[5*4:], d.BindSize)
	o.PutUint32(b[6*4:], d.WeakBindOff)
	o.PutUint32(b[7*4:], d.WeakBindSize)
	o.PutUint32(b[8*4:], d.LazyBindOff)
	o.PutUint32(b[9*4:], d.LazyBindSize)
	o.PutUint32(b[10*4:], d.ExportOff)
	o.PutUint32(b[11*4:], d.ExportSize)
	return int(d.Len)
}
func (l *DyldInfo) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.DyldInfoCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	return nil
}

func (d *DyldInfo) String() string {
	return fmt.Sprintf(
		"\n"+
			"\t\tRebase info: %5d bytes at offset:  0x%08X -> 0x%08X\n"+
			"\t\tBind info:   %5d bytes at offset:  0x%08X -> 0x%08X\n"+
			"\t\tWeak info:   %5d bytes at offset:  0x%08X -> 0x%08X\n"+
			"\t\tLazy info:   %5d bytes at offset:  0x%08X -> 0x%08X\n"+
			"\t\tExport info: %5d bytes at offset:  0x%08X -> 0x%08X",
		d.RebaseSize, d.RebaseOff, d.RebaseOff+d.RebaseSize,
		d.BindSize, d.BindOff, d.BindOff+d.BindSize,
		d.WeakBindSize, d.WeakBindOff, d.WeakBindOff+d.WeakBindSize,
		d.LazyBindSize, d.LazyBindOff, d.LazyBindOff+d.LazyBindSize,
		d.ExportSize, d.ExportOff, d.ExportOff+d.ExportSize,
	)
}
func (l *DyldInfo) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd      string `json:"load_cmd"`
		Len          uint32 `json:"length"`
		RebaseOff    uint32 `json:"rebase_offset"`
		RebaseSize   uint32 `json:"rebase_size"`
		BindOff      uint32 `json:"bind_offset"`
		BindSize     uint32 `json:"bind_size"`
		WeakBindOff  uint32 `json:"weak_bind_offset"`
		WeakBindSize uint32 `json:"weak_bind_size"`
		LazyBindOff  uint32 `json:"lazy_bind_offset"`
		LazyBindSize uint32 `json:"lazy_bind_size"`
		ExportOff    uint32 `json:"export_offset"`
		ExportSize   uint32 `json:"export_size"`
	}{
		LoadCmd:      l.Command().String(),
		Len:          l.Len,
		RebaseOff:    l.RebaseOff,
		RebaseSize:   l.RebaseSize,
		BindOff:      l.BindOff,
		BindSize:     l.BindSize,
		WeakBindOff:  l.WeakBindOff,
		WeakBindSize: l.WeakBindSize,
		LazyBindOff:  l.LazyBindOff,
		LazyBindSize: l.LazyBindSize,
		ExportOff:    l.ExportOff,
		ExportSize:   l.ExportSize,
	})
}

/*******************************************************************************
 * LC_DYLD_INFO_ONLY
 *******************************************************************************/

// DyldInfoOnly is compressed dyld information only
type DyldInfoOnly struct {
	DyldInfo
}

/*******************************************************************************
 * LC_LOAD_UPWARD_DYLIB
 *******************************************************************************/

// A UpwardDylib represents a Mach-O LC_LOAD_UPWARD_DYLIB load command.
type UpwardDylib struct {
	Dylib
}

/*******************************************************************************
 * LC_VERSION_MIN_MACOSX
 *******************************************************************************/

// VersionMinMacOSX build for MacOSX min OS version
type VersionMinMacOSX struct {
	VersionMin
}

/*******************************************************************************
 * LC_VERSION_MIN_IPHONEOS
 *******************************************************************************/

// VersionMiniPhoneOS build for iPhoneOS min OS version
type VersionMiniPhoneOS struct {
	VersionMin
}

/*******************************************************************************
 * LC_FUNCTION_STARTS
 *******************************************************************************/

// A FunctionStarts represents a Mach-O function starts command.
type FunctionStarts struct {
	LinkEditData
}

/*******************************************************************************
 * LC_DYLD_ENVIRONMENT
 *******************************************************************************/

// DyldEnvironment represents a Mach-O LC_DYLD_ENVIRONMENT command.
type DyldEnvironment struct {
	Dylinker
}

/*******************************************************************************
 * LC_MAIN
 *******************************************************************************/

// EntryPoint represents a Mach-O LC_MAIN command.
type EntryPoint struct {
	LoadBytes
	types.EntryPointCmd
}

func (e *EntryPoint) LoadSize() uint32 {
	return uint32(binary.Size(e.EntryPointCmd))
}
func (e *EntryPoint) Put(b []byte, o binary.ByteOrder) int {
	o.PutUint32(b[0*4:], uint32(e.LoadCmd))
	o.PutUint32(b[1*4:], e.Len)
	o.PutUint64(b[2*8:], e.EntryOffset)
	o.PutUint64(b[3*8:], e.StackSize)
	return int(e.Len)
}
func (e *EntryPoint) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, e.EntryPointCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", e.Command(), err)
	}
	return nil
}
func (e *EntryPoint) String() string {
	return fmt.Sprintf("Entry Point: 0x%016x, Stack Size: %#x", e.EntryOffset, e.StackSize)
}
func (e *EntryPoint) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Entry   uint64 `json:"entry_offset"`
		Stack   uint64 `json:"stack_size"`
	}{
		LoadCmd: e.Command().String(),
		Len:     e.Len,
		Entry:   e.EntryOffset,
		Stack:   e.StackSize,
	})
}

/*******************************************************************************
 * LC_DATA_IN_CODE
 *******************************************************************************/

// A DataInCode represents a Mach-O LC_DATA_IN_CODE command.
type DataInCode struct {
	LoadBytes
	types.DataInCodeCmd
	Entries []types.DataInCodeEntry
}

func (l *DataInCode) LoadSize() uint32 {
	return uint32(binary.Size(l.DataInCodeCmd))
}
func (l *DataInCode) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.DataInCodeCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	return nil
}
func (d *DataInCode) String() string {
	var ents string
	if len(d.Entries) > 0 {
		ents = "\n"
	}
	for _, e := range d.Entries {
		ents += fmt.Sprintf("\toffset: %#08x length: %d kind: %s\n", e.Offset, e.Length, e.Kind)
	}
	ents = strings.TrimSuffix(ents, "\n")
	return fmt.Sprintf(
		"offset=0x%08x-0x%08x size=%5d entries=%d%s",
		d.Offset, d.Offset+d.Size, d.Size, len(d.Entries), ents)
}
func (l *DataInCode) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Offset  uint32 `json:"offset"`
		Size    uint32 `json:"size"`
		Entries []struct {
			Offset uint32 `json:"offset"`
			Length uint16 `json:"length"`
			Kind   string `json:"kind"`
		} `json:"entries"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Offset:  l.Offset,
		Size:    l.Size,
		Entries: func() []struct {
			Offset uint32 `json:"offset"`
			Length uint16 `json:"length"`
			Kind   string `json:"kind"`
		} {
			ents := make([]struct {
				Offset uint32 `json:"offset"`
				Length uint16 `json:"length"`
				Kind   string `json:"kind"`
			}, len(l.Entries))
			for i, e := range l.Entries {
				ents[i].Offset = e.Offset
				ents[i].Length = e.Length
				ents[i].Kind = e.Kind.String()
			}
			return ents
		}(),
	})
}

/*******************************************************************************
 * LC_SOURCE_VERSION
 *******************************************************************************/

// A SourceVersion represents a Mach-O LC_SOURCE_VERSION command.
type SourceVersion struct {
	LoadBytes
	types.SourceVersionCmd
}

func (s *SourceVersion) LoadSize() uint32 {
	return uint32(binary.Size(s.SourceVersionCmd))
}
func (s *SourceVersion) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, s.SourceVersionCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", s.Command(), err)
	}
	return nil
}
func (s *SourceVersion) String() string {
	return s.Version.String()
}
func (s *SourceVersion) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Version string `json:"version"`
	}{
		LoadCmd: s.Command().String(),
		Len:     s.Len,
		Version: s.Version.String(),
	})
}

/*******************************************************************************
 * LC_DYLIB_CODE_SIGN_DRS Code signing DRs copied from linked dylibs
 *******************************************************************************/

type DylibCodeSignDrs struct {
	LinkEditData
}

/*******************************************************************************
 * LC_ENCRYPTION_INFO_64
 *******************************************************************************/

// A EncryptionInfo64 represents a Mach-O 64-bit encrypted segment information
type EncryptionInfo64 struct {
	LoadBytes
	types.EncryptionInfo64Cmd
}

func (e *EncryptionInfo64) LoadSize() uint32 {
	return uint32(binary.Size(e.EncryptionInfo64Cmd))
}
func (e *EncryptionInfo64) Put(b []byte, o binary.ByteOrder) int {
	o.PutUint32(b[0*4:], uint32(e.LoadCmd))
	o.PutUint32(b[1*4:], e.Len)
	o.PutUint32(b[2*4:], e.Offset)
	o.PutUint32(b[3*4:], e.Size)
	o.PutUint32(b[3*4:], uint32(e.CryptID))
	o.PutUint32(b[3*4:], e.Pad)

	return int(e.Len)
}
func (e *EncryptionInfo64) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, e.EncryptionInfo64Cmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", e.Command(), err)
	}
	return nil
}
func (e *EncryptionInfo64) String() string {
	if e.CryptID == 0 {
		return fmt.Sprintf("offset=0x%09x size=%#x (not-encrypted yet)", e.Offset, e.Size)
	}
	return fmt.Sprintf("offset=0x%09x size=%#x CryptID: %#x", e.Offset, e.Size, e.CryptID)
}
func (e *EncryptionInfo64) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Offset  uint32 `json:"offset"`
		Size    uint32 `json:"size"`
		CryptID uint32 `json:"crypt_id"`
		Pad     uint32 `json:"pad"`
	}{
		LoadCmd: e.Command().String(),
		Len:     e.Len,
		Offset:  e.Offset,
		Size:    e.Size,
		CryptID: uint32(e.CryptID),
		Pad:     e.Pad,
	})
}

/*******************************************************************************
 * LC_LINKER_OPTION - linker options in MH_OBJECT files
 *******************************************************************************/

// A LinkerOption represents a Mach-O LC_LINKER_OPTION command.
type LinkerOption struct {
	LoadBytes
	types.LinkerOptionCmd
	Options []string
}

func (l *LinkerOption) LoadSize() uint32 {
	var totalStrLen uint32
	for _, opt := range l.Options {
		totalStrLen += uint32(len(opt) + 1)
	}
	return pointerAlign(uint32(binary.Size(l.LinkerOptionCmd)) + totalStrLen)
}
func (l *LinkerOption) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, l.LinkerOptionCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	for _, opt := range l.Options {
		if _, err := buf.WriteString(opt + "\x00"); err != nil {
			return fmt.Errorf("failed to write %s to %s buffer: %v", opt, l.Command(), err)
		}
	}
	return padLoadCommand(buf, start, l.Command(), l.Len)
}
func (l *LinkerOption) String() string {
	return fmt.Sprintf("Options=%s", strings.Join(l.Options, ","))
}
func (l *LinkerOption) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string   `json:"load_cmd"`
		Len     uint32   `json:"length"`
		Options []string `json:"options"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Options: l.Options,
	})
}

/*******************************************************************************
 * LC_LINKER_OPTIMIZATION_HINT - linker options in MH_OBJECT files
 *******************************************************************************/

type LinkerOptimizationHint struct {
	LinkEditData
}

/*******************************************************************************
 * LC_VERSION_MIN_TVOS
 *******************************************************************************/

// VersionMinTvOS build for AppleTV min OS version
type VersionMinTvOS struct {
	VersionMin
}

/*******************************************************************************
 * LC_VERSION_MIN_WATCHOS
 *******************************************************************************/

// VersionMinWatchOS build for Watch min OS version
type VersionMinWatchOS struct {
	VersionMin
}

/*******************************************************************************
 * LC_NOTE - arbitrary data included within a Mach-O file
 *******************************************************************************/

// A Note represents a Mach-O LC_NOTE command.
type Note struct {
	LoadBytes
	types.NoteCmd
	bo   binary.ByteOrder
	Data []byte
}

func (n *Note) LoadSize() uint32 {
	return uint32(binary.Size(n.NoteCmd))
}
func (n *Note) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, n.NoteCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", n.Command(), err)
	}
	return nil
}
func (n *Note) String() string {
	var note string
	owner := string(bytes.Trim(n.DataOwner[:], "\x00"))
	switch owner {
	case "addrable bits":
		note = n.addrableBits()
	case "all image infos":
		note = n.allImageInfos()
	}

	base := fmt.Sprintf("offset=0x%08x-0x%08x size=%3d DataOwner: %q",
		n.Offset, n.Offset+n.Size, n.Size, owner)
	if note == "" {
		return base
	}
	return base + "\n" + note
}

// addrableBits describes the data, or returns an empty string if it cannot be read.
func (n *Note) addrableBits() string {
	const prefix = "       AddrableBits: version="
	r := bytes.NewReader(n.Data)
	var version uint32
	if err := binary.Read(r, n.bo, &version); err != nil {
		return ""
	}
	r.Seek(0, io.SeekStart)
	switch version {
	case 3:
		var bits types.NoteAddrableBitsV3
		if err := binary.Read(r, n.bo, &bits); err == nil {
			return fmt.Sprintf("%s%d, num_bits=%d", prefix, version, bits.NumAddrBits)
		}
	case 4:
		var bits types.NoteAddrableBitsV4
		if err := binary.Read(r, n.bo, &bits); err == nil {
			return fmt.Sprintf("%s%d, lo_bits=%d, hi_bits=%d",
				prefix, version, bits.LoAddrBits, bits.HiAddrBits)
		}
	}
	return ""
}

// allImageInfos describes the data, or returns an empty string if it cannot be read.
func (n *Note) allImageInfos() string {
	r := bytes.NewReader(n.Data)
	var infos types.NoteAllImageInfos
	if err := binary.Read(r, n.bo, &infos); err != nil {
		return ""
	}
	var note strings.Builder
	fmt.Fprintf(&note, "       AllImageInfos: version=%d img_count=%d",
		infos.Version, infos.InfoArrayCount)
	for _, img := range n.readImageInfos(r, infos.InfoArrayCount) {
		fmt.Fprintf(&note, "\n         %#x: uuid=%s '%s'",
			img.Entry.LoadAddress, img.Entry.UUID, img.Name)
		for _, seg := range img.Segments {
			fmt.Fprintf(&note, "\n           %#x %s",
				seg.VmAddr, string(bytes.Trim(seg.Name[:], "\x00")))
		}
	}
	return note.String()
}

// readImageInfos reads the image entries, then the segments of each image and
// then the name of each one.
func (n *Note) readImageInfos(r *bytes.Reader, count uint32) []types.NoteAllImageInfosImage {
	entries, err := readNoteRecords[types.NoteAllImageInfosImageEntry](r, n.bo, count)
	if err != nil {
		return nil
	}
	imgs := make([]types.NoteAllImageInfosImage, len(entries))
	for i, entry := range entries {
		imgs[i].Entry = entry
		segs, err := readNoteRecords[types.NoteAllImageInfosSegmentVmaddr](
			r, n.bo, entry.SegmentCount)
		if err == nil {
			imgs[i].Segments = segs
		}
	}
	for i := range imgs {
		if name, err := readString(r); err == nil {
			imgs[i].Name = name
		}
	}
	return imgs
}

// readNoteRecords reads count records. If r holds fewer, it skips to the end of
// r, because what follows the records cannot be found then.
func readNoteRecords[T any](r *bytes.Reader, bo binary.ByteOrder, count uint32) ([]T, error) {
	var record T
	size, left := binary.Size(record), r.Len()
	if uint64(count) > uint64(left/size) {
		r.Reset(nil)
		return nil, fmt.Errorf("%d records of %d bytes do not fit in the %d bytes left",
			count, size, left)
	}
	records := make([]T, count)
	if err := binary.Read(r, bo, records); err != nil {
		return nil, fmt.Errorf("failed to read %d records: %w", count, err)
	}
	return records, nil
}

func (n *Note) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd   string `json:"load_cmd"`
		Len       uint32 `json:"length"`
		DataOwner string `json:"data_owner"`
		Offset    uint64 `json:"offset"`
		Size      uint64 `json:"size"`
	}{
		LoadCmd:   n.Command().String(),
		Len:       n.Len,
		DataOwner: string(n.DataOwner[:]),
		Offset:    n.Offset,
		Size:      n.Size,
	})
}

/*******************************************************************************
 * LC_BUILD_VERSION
 *******************************************************************************/

// A BuildVersion represents a Mach-O build for platform min OS version.
type BuildVersion struct {
	LoadBytes
	types.BuildVersionCmd
	Tools []types.BuildVersionTool
}

func (b *BuildVersion) LoadSize() uint32 {
	return uint32(binary.Size(b.BuildVersionCmd) + binary.Size(b.Tools))
}
func (b *BuildVersion) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, b.BuildVersionCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", b.Command(), err)
	}
	if err := binary.Write(buf, o, b.Tools); err != nil {
		return fmt.Errorf("failed to write build tools to buffer: %v", err)
	}
	return nil
}
func (b *BuildVersion) String() string {
	if b.NumTools > 0 {
		if b.NumTools == 1 {
			return fmt.Sprintf("Platform: %s, MinOS: %s, SDK: %s, Tool: %s (%s)",
				b.Platform,
				b.Minos,
				b.Sdk,
				b.Tools[0].Tool,
				b.Tools[0].Version)
		} else {
			var tools []string
			for _, t := range b.Tools {
				tools = append(tools, fmt.Sprintf("%s (%s)", t.Tool, t.Version))
			}
			return fmt.Sprintf("Platform: %s, MinOS: %s, SDK: %s, Tools: [%s]",
				b.Platform,
				b.Minos,
				b.Sdk,
				strings.Join(tools, ", "))
		}
	}
	return fmt.Sprintf("Platform: %s, SDK: %s", b.Platform, b.Sdk)
}
func (b *BuildVersion) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd  string                   `json:"load_cmd"`
		Len      uint32                   `json:"length"`
		Platform string                   `json:"platform"`
		Minos    string                   `json:"min_os"`
		Sdk      string                   `json:"sdk"`
		NumTools uint32                   `json:"num_tools"`
		Tools    []types.BuildVersionTool `json:"tools"`
	}{
		LoadCmd:  b.Command().String(),
		Len:      b.Len,
		Platform: b.Platform.String(),
		Minos:    b.Minos.String(),
		Sdk:      b.Sdk.String(),
		NumTools: b.NumTools,
		Tools:    b.Tools,
	})
}

/*******************************************************************************
 * LC_DYLD_EXPORTS_TRIE
 *******************************************************************************/

// A DyldExportsTrie used with linkedit_data_command, payload is trie
type DyldExportsTrie struct {
	LinkEditData
}

/*******************************************************************************
 * LC_DYLD_CHAINED_FIXUPS
 *******************************************************************************/

// A DyldChainedFixups used with linkedit_data_command
type DyldChainedFixups struct {
	LinkEditData
}

/*******************************************************************************
 * LC_FILESET_ENTRY
 *******************************************************************************/

// FilesetEntry used with fileset_entry_command
type FilesetEntry struct {
	LoadBytes
	types.FilesetEntryCmd
	EntryID string // contained entry id
}

func (l *FilesetEntry) LoadSize() uint32 {
	return pointerAlign(uint32(binary.Size(l.FilesetEntryCmd)) + uint32(len(l.EntryID)) + 1)
}
func (l *FilesetEntry) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, l.FilesetEntryCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	if _, err := buf.WriteString(l.EntryID + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to %s buffer: %v", l.EntryID, l.Command(), err)
	}
	return padLoadCommand(buf, start, l.Command(), l.Len)
}
func (f *FilesetEntry) String() string {
	return fmt.Sprintf("offset=0x%09x addr=0x%016x %s", f.FileOffset, f.Addr, f.EntryID)
}
func (l *FilesetEntry) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Offset  uint64 `json:"offset"`
		Addr    uint64 `json:"address"`
		EntryID string `json:"entry_id"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Offset:  l.FileOffset,
		Addr:    l.Addr,
		EntryID: l.EntryID,
	})
}

/*******************************************************************************
 * LC_ATOM_INFO
 *******************************************************************************/

type AtomInfo struct {
	LinkEditData
}

/*******************************************************************************
 * LC_FUNCTION_VARIANTS
 *******************************************************************************/

type FunctionVariants struct {
	LinkEditData
	Data *types.FuncVarData
}

func (l *FunctionVariants) String() string {
	if l.Data == nil || len(l.Data.Tables) == 0 {
		return fmt.Sprintf("offset=0x%09x size=0x%x", l.Offset, l.Size)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "offset=0x%09x size=0x%x", l.Offset, l.Size)
	for i, table := range l.Data.Tables {
		fmt.Fprintf(&out, "\n\t\ttable #%d", i)
		fmt.Fprintf(&out, "\n\t\t  namespace: %s", table.Kind)
		maxFlagLen := 0
		for _, entry := range table.Entries {
			flags := entry.GetFlags()
			var flagStrs []string
			for _, f := range flags {
				flagStrs = append(flagStrs, types.FuncVarFlagName(table.Kind, f))
			}
			flagsDesc := strings.Join(flagStrs, ", ")
			if len(flagStrs) == 0 {
				flagsDesc = "default"
			}
			flagInfo := fmt.Sprintf("flag: 0x%02X (%q)", entry.FlagBitNums[0], flagsDesc)
			if len(flagInfo) > maxFlagLen {
				maxFlagLen = len(flagInfo)
			}
		}
		for _, entry := range table.Entries {
			// Get flag names
			flags := entry.GetFlags()
			var flagStrs []string
			for _, f := range flags {
				flagStrs = append(flagStrs, types.FuncVarFlagName(table.Kind, f))
			}
			flagsDesc := strings.Join(flagStrs, ", ")
			if len(flagStrs) == 0 {
				flagsDesc = "default"
			}
			flagInfo := fmt.Sprintf("flag: 0x%02X (%q)", entry.FlagBitNums[0], flagsDesc)
			// Format: function address flags symbol
			if entry.Symbol != "" {
				fmt.Fprintf(&out, "\n\t\t   function: 0x%08X %-*s %s",
					entry.ImplValue(), maxFlagLen, flagInfo, entry.Symbol)
			} else {
				fmt.Fprintf(&out, "\n\t\t   function: 0x%08X %s",
					entry.ImplValue(), flagInfo)
			}
		}
	}
	return out.String()
}
func (l *FunctionVariants) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string             `json:"load_cmd"`
		Len     uint32             `json:"length"`
		Offset  uint32             `json:"offset"`
		Size    uint32             `json:"size"`
		Data    *types.FuncVarData `json:"data,omitempty"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Offset:  l.Offset,
		Size:    l.Size,
		Data:    l.Data,
	})
}

// ParseFunctionVariants parses the LC_FUNCTION_VARIANTS payload data
func ParseFunctionVariants(data []byte, bo binary.ByteOrder) (*types.FuncVarData, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("function variants data too small: %d bytes", len(data))
	}

	r := bytes.NewReader(data)

	var tableCount uint32
	if err := binary.Read(r, bo, &tableCount); err != nil {
		return nil, fmt.Errorf("failed to read table count: %v", err)
	}

	if tableCount == 0 {
		return &types.FuncVarData{}, nil
	}

	size := uint64(tableCount) * uint64(binary.Size(uint32(0)))
	if size > uint64(r.Len()) {
		return nil, fmt.Errorf(
			"offsets of %d function variant tables take %d bytes but %d are left",
			tableCount, size, r.Len())
	}
	tableOffsets := make([]uint32, tableCount)
	if err := binary.Read(r, bo, tableOffsets); err != nil {
		return nil, fmt.Errorf("failed to read table offsets: %v", err)
	}

	return parseFunctionVariantTables(data, tableOffsets, bo)
}

// parseFunctionVariantTables parses the table at each offset in data.
func parseFunctionVariantTables(
	data []byte, offsets []uint32, bo binary.ByteOrder,
) (*types.FuncVarData, error) {
	result := &types.FuncVarData{
		Tables: make([]types.FuncVarTable, len(offsets)),
	}
	entries := 0
	for i, offset := range offsets {
		if uint64(offset) >= uint64(len(data)) {
			return nil, fmt.Errorf("table %d offset %d exceeds data size %d", i, offset, len(data))
		}
		table, err := parseFunctionVariantTable(data[offset:], bo)
		if err != nil {
			return nil, fmt.Errorf("failed to read table %d: %v", i, err)
		}
		// Each offset has a table of its own, so together they fit in the data.
		if entries += len(table.Entries); entries > len(data)/funcVarEntrySize {
			return nil, fmt.Errorf("function variant tables overlap: the first %d have %d entries "+
				"of %d bytes but the data has %d bytes", i+1, entries, funcVarEntrySize, len(data))
		}
		result.Tables[i] = table
	}

	return result, nil
}

const funcVarEntrySize = 8 // the implementation and four flag bit numbers

// parseFunctionVariantTable parses the table at the start of data.
func parseFunctionVariantTable(data []byte, bo binary.ByteOrder) (types.FuncVarTable, error) {
	r := bytes.NewReader(data)
	var table types.FuncVarTable
	var kind, count uint32
	if err := binary.Read(r, bo, &kind); err != nil {
		return table, fmt.Errorf("failed to read kind: %v", err)
	}
	if err := binary.Read(r, bo, &count); err != nil {
		return table, fmt.Errorf("failed to read count: %v", err)
	}
	size := uint64(count) * funcVarEntrySize
	if size > uint64(r.Len()) {
		return table, fmt.Errorf("%d entries take %d bytes but %d are left", count, size, r.Len())
	}

	table.Kind = types.FuncVarTableKind(kind)
	table.Entries = make([]types.FuncVarEntry, count)
	for i := range table.Entries {
		entry := &table.Entries[i]
		if err := binary.Read(r, bo, &entry.Impl); err != nil {
			return table, fmt.Errorf("failed to read entry %d impl: %v", i, err)
		}
		if _, err := io.ReadFull(r, entry.FlagBitNums[:]); err != nil {
			return table, fmt.Errorf("failed to read entry %d flags: %v", i, err)
		}
	}
	return table, nil
}

/*******************************************************************************
 * LC_FUNCTION_VARIANT_FIXUPS
 *******************************************************************************/

type FunctionVariantFixups struct {
	LinkEditData
	Data *types.FuncVarFixupsData
}

func (l *FunctionVariantFixups) String() string {
	if l.Data == nil || len(l.Data.Fixups) == 0 {
		return fmt.Sprintf("offset=0x%09x size=0x%x", l.Offset, l.Size)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "offset=0x%09x size=0x%x fixups=%d", l.Offset, l.Size, len(l.Data.Fixups))
	for i, fixup := range l.Data.Fixups {
		fmt.Fprintf(&out, "\n\t\t[%d] seg=%d off=0x%08X variant=%d",
			i, fixup.SegIndex, fixup.SegOffset, fixup.VariantIndex)
		if fixup.PACAuth {
			fmt.Fprintf(&out, " pac(key=%d div=0x%04X addr=%v)",
				fixup.PACKey, fixup.PACDiversity, fixup.PACAddress)
		}
	}
	return out.String()
}
func (l *FunctionVariantFixups) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string                   `json:"load_cmd"`
		Len     uint32                   `json:"length"`
		Offset  uint32                   `json:"offset"`
		Size    uint32                   `json:"size"`
		Data    *types.FuncVarFixupsData `json:"data,omitempty"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Offset:  l.Offset,
		Size:    l.Size,
		Data:    l.Data,
	})
}

// ParseFunctionVariantFixups parses the LC_FUNCTION_VARIANT_FIXUPS payload data
func ParseFunctionVariantFixups(data []byte, bo binary.ByteOrder) (*types.FuncVarFixupsData, error) {
	if len(data) == 0 {
		return &types.FuncVarFixupsData{}, nil
	}

	// Each fixup is 8 bytes
	if len(data)%8 != 0 {
		return nil, fmt.Errorf("function variant fixups data size %d is not a multiple of 8", len(data))
	}

	numFixups := len(data) / 8
	result := &types.FuncVarFixupsData{
		Fixups: make([]types.FuncVarFixup, numFixups),
	}

	r := bytes.NewReader(data)
	for i := 0; i < numFixups; i++ {
		var segOffset uint32
		var packed uint32
		if err := binary.Read(r, bo, &segOffset); err != nil {
			return nil, fmt.Errorf("failed to read fixup %d segOffset: %v", i, err)
		}
		if err := binary.Read(r, bo, &packed); err != nil {
			return nil, fmt.Errorf("failed to read fixup %d packed: %v", i, err)
		}

		// Unpack the bitfields:
		// segIndex     :  4 (bits 0-3)
		// variantIndex :  8 (bits 4-11)
		// pacAuth      :  1 (bit 12)
		// pacAddress   :  1 (bit 13)
		// pacKey       :  2 (bits 14-15)
		// pacDiversity : 16 (bits 16-31)
		result.Fixups[i] = types.FuncVarFixup{
			SegOffset:    segOffset,
			SegIndex:     uint8(packed & 0xF),
			VariantIndex: uint8((packed >> 4) & 0xFF),
			PACAuth:      (packed>>12)&1 != 0,
			PACAddress:   (packed>>13)&1 != 0,
			PACKey:       uint8((packed >> 14) & 0x3),
			PACDiversity: uint16((packed >> 16) & 0xFFFF),
		}
	}

	return result, nil
}

/*******************************************************************************
 * LC_TARGET_TRIPLE
 *******************************************************************************/

type TargetTriple struct {
	LoadBytes
	types.TargetTripleCmd
	Target string
}

func (t *TargetTriple) LoadSize() uint32 {
	return pointerAlign(uint32(binary.Size(t.TargetTripleCmd)) + uint32(len(t.Target)) + 1)
}
func (t *TargetTriple) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, t.TargetTripleCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", t.Command(), err)
	}
	if _, err := buf.WriteString(t.Target + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to LC buffer: %v", t.Target, err)
	}
	return padLoadCommand(buf, start, t.Command(), t.Len)
}
func (t *TargetTriple) String() string {
	return t.Target
}
func (t *TargetTriple) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Target  string `json:"target"`
	}{
		LoadCmd: t.Command().String(),
		Len:     t.Len,
		Target:  t.Target,
	})
}

/*******************************************************************************
 * LC_SEP_CACHE_SLIDE
 *******************************************************************************/

type SepCacheSlide struct {
	LoadBytes
	types.SepCacheSlideCmd
}

func (l *SepCacheSlide) LoadSize() uint32 {
	return uint32(binary.Size(l.SepCacheSlideCmd))
}
func (l *SepCacheSlide) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.SepCacheSlideCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	return nil
}
func (l *SepCacheSlide) String() string {
	return fmt.Sprintf("slide=0x%09x", (l.Offset&0xFFFFF)-0x8000)
}
func (l *SepCacheSlide) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Offset  uint32 `json:"offset"`
		Size    uint32 `json:"size"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Offset:  l.Offset,
		Size:    l.Size,
	})
}

/*******************************************************************************
 * LC_SEP_UNKNOWN_2
 *******************************************************************************/

type SepUnknown2 struct {
	LinkEditData
}

/*******************************************************************************
 * LC_SEP_UNKNOWN_3
 *******************************************************************************/

type SepUnknown3 struct {
	LinkEditData
}

/*******************************************************************************
 * LC_LAZY_LOAD_DYLIB_INFO
 *******************************************************************************/

// LazyLoadDylibInfo is a Mach-O LC_LAZY_LOAD_DYLIB_INFO load command (0x3a / 58).
// It is a linkedit_data_command pointing at a blob in the __LINKEDIT segment.
// Data holds the decoded payload once File.GetLazyLoadedDylibs (or Enrich) is called.
type LazyLoadDylibInfo struct {
	LinkEditData
	Data *LazyLoadedDylib
}

func (l *LazyLoadDylibInfo) String() string {
	if l.Data == nil {
		return fmt.Sprintf("offset=0x%09x size=0x%x", l.Offset, l.Size)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "offset=0x%09x size=0x%x %s", l.Offset, l.Size, l.Data.LoadPath)
	if l.Data.Weak {
		out.WriteString(" (weak)")
	}
	fmt.Fprintf(&out, " (%s)", l.Data.PointerFormat)
	if len(l.Data.Fixups) > 0 {
		for _, fx := range l.Data.Fixups {
			fmt.Fprintf(&out, "\n\t\t%#011x", fx.Address)
			if fx.Auth {
				fmt.Fprintf(&out, " (auth: key=%s addrDiv=%t div=%#x)", fixupchains.KeyName(uint64(fx.Key)), fx.AddrDiv, fx.Diversity)
			}
			fmt.Fprintf(&out, "  %s", fx.Symbol)
		}
	} else {
		for _, sym := range l.Data.Symbols {
			fmt.Fprintf(&out, "\n\t\t%s", sym)
		}
	}
	return out.String()
}
func (l *LazyLoadDylibInfo) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string           `json:"load_cmd"`
		Len     uint32           `json:"length"`
		Offset  uint32           `json:"offset"`
		Size    uint32           `json:"size"`
		Data    *LazyLoadedDylib `json:"data,omitempty"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Offset:  l.Offset,
		Size:    l.Size,
		Data:    l.Data,
	})
}

// LazyLoadedDylib is the decoded LC_LAZY_LOAD_DYLIB_INFO payload, mirroring
// dyld's LazyLoadDylibLinkEdit structure.
type LazyLoadedDylib struct {
	LoadPath              string                `json:"load_path"`                // dylib path to lazily load
	Weak                  bool                  `json:"weak"`                     // may be missing at runtime (flag bit 0)
	PointerFormat         fixupchains.DCPtrKind `json:"pointer_format"`           // DYLD_CHAINED_PTR_* format of the fixup chain
	Symbols               []string              `json:"symbols,omitempty"`        // bound symbol names
	Fixups                []LazyLoadFixup       `json:"fixups,omitempty"`         // GOT slots bound by the fixup chain (populated by File.GetLazyLoadedDylibs)
	ChainStartImageOffset uint32                `json:"chain_start_image_offset"` // image offset of the fixup chain start
}

// LazyLoadFixup is one entry of an LC_LAZY_LOAD_DYLIB_INFO fixup chain: a slot
// that is bound to a lazily-loaded symbol when the dylib is loaded.
type LazyLoadFixup struct {
	Address   uint64 `json:"address"`             // VM address of the bound slot
	Offset    uint64 `json:"offset"`              // file offset of the bound slot
	Ordinal   uint32 `json:"ordinal"`             // index into Symbols
	Symbol    string `json:"symbol,omitempty"`    // Symbols[Ordinal], when resolvable
	Auth      bool   `json:"auth"`                // PAC-signed slot
	Key       uint8  `json:"key,omitempty"`       // PAC key (0=IA 1=IB 2=DA 3=DB) when Auth
	AddrDiv   bool   `json:"addr_div,omitempty"`  // PAC address diversity when Auth
	Diversity uint16 `json:"diversity,omitempty"` // PAC diversity constant when Auth
}

const (
	lazyLoadDylibHeaderSize       = 24
	lazyLoadDylibFlagWeak         = 0x0001 // flags bit 0: weak-linked ("may be missing")
	lazyLoadDylibFlagImageOffset  = 4      // header offset of flagImageOffset
	lazyLoadDylibChainStartOffset = 12     // header offset of chainStartImageOffset
)

// ParseLazyLoadDylibInfo decodes an LC_LAZY_LOAD_DYLIB_INFO __LINKEDIT payload.
// All offsets are validated against the blob length so that malformed or
// truncated input returns an error rather than panicking.
func ParseLazyLoadDylibInfo(data []byte, bo binary.ByteOrder) (*LazyLoadedDylib, error) {
	if len(data) < lazyLoadDylibHeaderSize {
		return nil, fmt.Errorf("lazy load dylib info payload too small: %d bytes (need >= %d)", len(data), lazyLoadDylibHeaderSize)
	}

	blobLen := uint32(len(data))

	// Header layout: loadPathOffset@0, flagImageOffset@4, flags@8, pointerFormat@10,
	// chainStartImageOffset@12, symbolsCount@16, symbolStringArrayOffset@20.
	// flagImageOffset (the runtime "loaded" flag global) is not used here.
	loadPathOffset := bo.Uint32(data[0:4])
	flags := bo.Uint16(data[8:10])
	pointerFormat := bo.Uint16(data[10:12])
	chainStartImageOffset := bo.Uint32(data[lazyLoadDylibChainStartOffset:])
	symbolsCount := bo.Uint32(data[16:20])
	symbolStringArrayOffset := bo.Uint32(data[20:24])

	if loadPathOffset >= blobLen {
		return nil, fmt.Errorf("lazy load dylib info loadPathOffset 0x%x exceeds payload size 0x%x", loadPathOffset, blobLen)
	}

	// symbol offset array must fit: symbolStringArrayOffset + 4*symbolsCount <= len
	arrayEnd := uint64(symbolStringArrayOffset) + 4*uint64(symbolsCount)
	if arrayEnd > uint64(blobLen) {
		return nil, fmt.Errorf("lazy load dylib info symbol offset array end 0x%x exceeds payload size 0x%x", arrayEnd, blobLen)
	}

	lld := &LazyLoadedDylib{
		LoadPath:              cstring(data[loadPathOffset:]),
		Weak:                  flags&lazyLoadDylibFlagWeak != 0,
		PointerFormat:         fixupchains.DCPtrKind(pointerFormat),
		ChainStartImageOffset: chainStartImageOffset,
	}

	if symbolsCount > 0 {
		lld.Symbols = make([]string, symbolsCount)
		for i := uint32(0); i < symbolsCount; i++ {
			off := symbolStringArrayOffset + i*4
			strOff := bo.Uint32(data[off : off+4])
			if strOff >= blobLen {
				return nil, fmt.Errorf("lazy load dylib info symbol %d string offset 0x%x exceeds payload size 0x%x", i, strOff, blobLen)
			}
			lld.Symbols[i] = cstring(data[strOff:])
		}
	}

	return lld, nil
}

/*******************************************************************************
 * COMMON COMMANDS
 *******************************************************************************/

// A Dylib represents a Mach-O LC_ID_DYLIB, LC_LOAD_{,WEAK_}DYLIB,LC_REEXPORT_DYLIB load command.
type Dylib struct {
	LoadBytes
	types.DylibCmd
	Name  string
	Flags types.DylibUseFlags // set when encoded as a dylib_use_command
}

// IsDylibUseCmd reports whether the command uses the alternate dylib_use_command
// encoding (name offset 28 + marker in the timestamp field), mirroring dyld's
// UnsafeHeader::loadCommandToDylibKind detection.
func (d *Dylib) IsDylibUseCmd() bool {
	return d.NameOffset == uint32(binary.Size(types.DylibUseCmd{})) && d.Timestamp == types.DYLIB_USE_MARKER
}

func (d *Dylib) setDylibUseFlags(b []byte, o binary.ByteOrder) {
	if !d.IsDylibUseCmd() {
		return
	}
	d.Flags = types.DylibUseFlags(o.Uint32(b[binary.Size(types.DylibCmd{}):]))
}

func (d *Dylib) LoadSize() uint32 {
	headerSize := uint32(binary.Size(d.DylibCmd))
	if d.IsDylibUseCmd() {
		headerSize = uint32(binary.Size(types.DylibUseCmd{}))
	}
	return pointerAlign(headerSize + uint32(len(d.Name)) + 1)
}
func (d *Dylib) Put(b []byte, o binary.ByteOrder) int {
	o.PutUint32(b[0*4:], uint32(d.LoadCmd))
	o.PutUint32(b[1*4:], d.Len)
	o.PutUint32(b[2*4:], d.NameOffset)
	o.PutUint32(b[3*4:], d.Timestamp)
	o.PutUint32(b[4*4:], uint32(d.CurrentVersion))
	o.PutUint32(b[5*4:], uint32(d.CompatVersion))
	if d.IsDylibUseCmd() {
		o.PutUint32(b[6*4:], uint32(d.Flags))
		return 7 * binary.Size(uint32(0))
	}
	return 6 * binary.Size(uint32(0))
}
func (d *Dylib) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, d.DylibCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", d.Command(), err)
	}
	if d.IsDylibUseCmd() {
		if err := binary.Write(buf, o, d.Flags); err != nil {
			return fmt.Errorf("failed to write %s flags to buffer: %v", d.Command(), err)
		}
	}
	if _, err := buf.WriteString(d.Name + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to %s buffer: %v", d.Name, d.Command(), err)
	}
	return padLoadCommand(buf, start, d.Command(), d.Len)
}
func (d *Dylib) String() string {
	if flags := d.Flags.List(); len(flags) > 0 {
		return fmt.Sprintf("%s (%s) [%s]", d.Name, d.CurrentVersion, strings.Join(flags, " "))
	}
	return fmt.Sprintf("%s (%s)", d.Name, d.CurrentVersion)
}
func (d *Dylib) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd   string   `json:"load_cmd"`
		Len       uint32   `json:"length"`
		Name      string   `json:"name"`
		Timestamp uint32   `json:"timestamp"`
		Current   string   `json:"current_version"`
		Compat    string   `json:"compatibility_version"`
		Flags     []string `json:"flags,omitempty"`
	}{
		LoadCmd:   d.Command().String(),
		Len:       d.Len,
		Name:      d.Name,
		Timestamp: d.Timestamp,
		Current:   d.CurrentVersion.String(),
		Compat:    d.CompatVersion.String(),
		Flags:     d.Flags.List(),
	})
}

// A Dylinker represents a Mach-O LC_ID_DYLINKER, LC_LOAD_DYLINKER or LC_DYLD_ENVIRONMENT load command.
type Dylinker struct {
	LoadBytes
	types.DylinkerCmd
	Name string
}

func (d *Dylinker) LoadSize() uint32 {
	return pointerAlign(uint32(binary.Size(d.DylinkerCmd)) + uint32(len(d.Name)) + 1)
}
func (d *Dylinker) Put(b []byte, o binary.ByteOrder) int {
	o.PutUint32(b[0*4:], uint32(d.LoadCmd))
	o.PutUint32(b[1*4:], d.Len)
	o.PutUint32(b[2*4:], d.NameOffset)
	return 3 * binary.Size(uint32(0))
}
func (d *Dylinker) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	start := buf.Len()
	if err := binary.Write(buf, o, d.DylinkerCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", d.Command(), err)
	}
	if _, err := buf.WriteString(d.Name + "\x00"); err != nil {
		return fmt.Errorf("failed to write %s to %s buffer: %v", d.Name, d.Command(), err)
	}
	return padLoadCommand(buf, start, d.Command(), d.Len)
}
func (d *Dylinker) String() string {
	return d.Name
}
func (d *Dylinker) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Name    string `json:"name"`
	}{
		LoadCmd: d.Command().String(),
		Len:     d.Len,
		Name:    d.Name,
	})
}

// A VersionMin represents a Mach-O LC_VERSION_MIN_* command.
type VersionMin struct {
	LoadBytes
	types.VersionMinCmd
}

func (v *VersionMin) LoadSize() uint32 {
	return uint32(binary.Size(v.VersionMinCmd))
}
func (v *VersionMin) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, v.VersionMinCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", v.Command(), err)
	}
	return nil
}
func (v *VersionMin) String() string {
	return fmt.Sprintf("Version=%s, SDK=%s", v.Version, v.Sdk)
}
func (v *VersionMin) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Version string `json:"version"`
		SDK     string `json:"sdk"`
	}{
		LoadCmd: v.Command().String(),
		Len:     v.Len,
		Version: v.Version.String(),
		SDK:     v.Sdk.String(),
	})
}

// A LinkEditData represents a Mach-O linkedit data command.
/* LC_CODE_SIGNATURE, LC_SEGMENT_SPLIT_INFO, LC_FUNCTION_STARTS, LC_DATA_IN_CODE,
   LC_DYLIB_CODE_SIGN_DRS, LC_LINKER_OPTIMIZATION_HINT, LC_DYLD_EXPORTS_TRIE, or LC_DYLD_CHAINED_FIXUPS. */
type LinkEditData struct {
	LoadBytes
	types.LinkEditDataCmd
}

// trailer returns the bytes of a parsed command that follow its
// linkedit_data_command fields. Apple-private commands such as
// LC_SEP_UNKNOWN_2 carry a variable-length list there, which must survive a
// rewrite of the command.
func (l *LinkEditData) trailer() []byte {
	fields := binary.Size(l.LinkEditDataCmd)
	if int(l.Len) <= fields || len(l.LoadBytes) < int(l.Len) {
		return nil
	}
	return l.LoadBytes[fields:l.Len]
}
func (l *LinkEditData) LoadSize() uint32 {
	return uint32(binary.Size(l.LinkEditDataCmd) + len(l.trailer()))
}
func (l *LinkEditData) Write(buf *bytes.Buffer, o binary.ByteOrder) error {
	if err := binary.Write(buf, o, l.LinkEditDataCmd); err != nil {
		return fmt.Errorf("failed to write %s to buffer: %v", l.Command(), err)
	}
	buf.Write(l.trailer())
	return nil
}
func (l *LinkEditData) String() string {
	return fmt.Sprintf("offset=0x%09x size=%#x", l.Offset, l.Size)
}
func (l *LinkEditData) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LoadCmd string `json:"load_cmd"`
		Len     uint32 `json:"length"`
		Offset  uint32 `json:"offset"`
		Size    uint32 `json:"size"`
	}{
		LoadCmd: l.Command().String(),
		Len:     l.Len,
		Offset:  l.Offset,
		Size:    l.Size,
	})
}
