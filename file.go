package macho

// High level access to low level data structures.

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf16"

	"github.com/blacktop/go-dwarf"

	"github.com/blacktop/go-macho/internal/objcreader"
	"github.com/blacktop/go-macho/internal/saferio"
	"github.com/blacktop/go-macho/pkg/codesign"
	"github.com/blacktop/go-macho/pkg/fixupchains"
	"github.com/blacktop/go-macho/pkg/trie"
	"github.com/blacktop/go-macho/pkg/xar"
	"github.com/blacktop/go-macho/types"
)

// A File represents an open Mach-O file.
type File struct {
	FileTOC

	Symtab   *Symtab
	Dysymtab *Dysymtab

	vma *types.VMAddrConverter
	exp []trie.TrieExport // guarded by fixupsMu

	fixupsMu sync.Mutex // held to parse exp or a part of fixups and to replace them
	fixups   atomic.Pointer[fixupState]

	// Set once a caller can have exp, and so change it. Lookups scan the slice
	// from then on instead of using its index.
	exportsExposed atomic.Bool

	// Built on first use. They are atomic because lookups may run concurrently.
	symbolsByAddr atomic.Pointer[addressIndex[Symbol]]
	exportsByAddr atomic.Pointer[addressIndex[trie.TrieExport]]
	functionIndex atomic.Pointer[functionIndex]

	objc         *objcreader.Reader
	swift        map[uint64]any
	swiftClasses *swiftClassIndex // built lazily from GetSwiftTypes for ivar type lookups
	ledata       *bytes.Buffer    // tmp storage of linkedit data

	objcOnce               sync.Once
	exportAddressOnlyBinds bool // see WithAddressOnlyBinds

	sharedCacheRelativeSelectorBaseVMAddress uint64 // objc_opt version 16
	swiftAutoDemangle                        bool

	sr     types.MachoReader
	cr     types.MachoReader
	closer io.Closer

	allSegments      Segments // as NewFile found them, with only the extents of excluded ones
	segmentsExcluded bool     // FileConfig left out a segment command, so Loads lacks it

	customAddressReader    bool // the active reader or address map was supplied through FileConfig
	customPointerConverter bool // FileConfig supplied the pointer representation's decoder
}

// fixupState holds what was parsed from the fixups and the export tries since the
// last ResetFixupsCache. Each part is built on first use and then does not change.
type fixupState struct {
	chained         atomic.Pointer[fixupchains.DyldChainedFixups]
	binds           atomic.Pointer[bindInfo]
	rebases         atomic.Pointer[rebaseInfo]
	rebaseTargets   atomic.Pointer[rebaseTargets]
	exports         atomic.Pointer[[]byte] // the trie of LC_DYLD_EXPORTS_TRIE
	dyldInfoExports atomic.Pointer[[]byte] // the trie of LC_DYLD_INFO(_ONLY)
}

type bindInfo struct {
	binds  types.Binds
	err    error // why the bind info could not be read
	bySlot atomic.Pointer[addressIndex[types.Bind]]

	// Set once a caller can have binds, and so change them.
	exposed atomic.Bool
}

type rebaseInfo struct {
	rebases []types.Rebase
	err     error // why the rebase info could not be read
}

type rebaseTargets struct {
	bySlot map[uint64]uint64
	values map[uint64]struct{} // the stored pointers
}

/*
 * Mach-O reader
 */

var ErrMachOArchNotSupported = errors.New("MachO arch not supported")
var ErrMachOSectionNotFound = errors.New("MachO missing required section")
var ErrMachODyldInfoNotFound = errors.New("LC_DYLD_INFO(_ONLY) not found")
var ErrMachONoBindInfo = errors.New("MachO does not contain bind information (fixups)")
var errNotBind = errors.New("is not a bind")
var errNoImports = errors.New("MachO does not contain dyld chained fixups imports")

var ErrCStringNoTerminator = errors.New("cstring has no terminator")
var ErrCStringNotFound = errors.New("cstring not found")

// cstringBufPool reuses 4 KiB read buffers in the C-string readers to avoid hammering
// the allocator's mcentral lock when many goroutines read C strings concurrently.
var cstringBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0x1000)
		return &b
	},
}

// FormatError is returned by some operations if the data does
// not have the correct format for an object file.
type FormatError struct {
	off int64
	msg string
	val any
}

func (e *FormatError) Error() string {
	msg := e.msg
	if e.val != nil {
		msg += fmt.Sprintf(" '%v'", e.val)
	}
	msg += fmt.Sprintf(" in record at byte %#x", e.off)
	return msg
}

func loadInSlice(c types.LoadCmd, list []types.LoadCmd) bool {
	return slices.Contains(list, c)
}

// FileConfig is a MachO file config object
type FileConfig struct {
	Offset               int64
	LoadIncluding        []types.LoadCmd
	LoadExcluding        []types.LoadCmd
	VMAddrConverter      types.VMAddrConverter
	SectionReader        types.MachoReader
	CacheReader          types.MachoReader
	RelativeSelectorBase uint64
	// StringTableLookup, if set, replaces NewFile's own read of the LC_SYMTAB
	// string table. NewFile calls it once per LC_SYMTAB with the command's raw
	// Stroff and Strsize. offset is in the coordinate space of the reader
	// NewFile would otherwise read the table from: CacheReader if set, else
	// SectionReader, else r. Neither value has been checked against that
	// reader, so a lookup that serves the table must validate
	// [offset, offset+size) itself.
	//
	// nameAt(off) returns the bytes from off up to, but not including, the
	// first NUL, or up to size if there is none. NewFile calls it only with
	// off < size and only while NewFile runs, and fails if a returned name
	// extends past size.
	//
	// NewFile keeps neither function, but it stores the returned strings, or
	// substrings of them, in File.Symtab, and they can outlive the File. They
	// must stay valid and unmodified for as long as they are used. Ordinary Go
	// strings satisfy this; a string built with unsafe.String must keep its
	// backing memory valid and unchanged.
	//
	// Returning (nil, nil) declines the table, and NewFile reads its own copy
	// as if no lookup were set. A non-nil error fails NewFile, whose error
	// wraps it. Files opened through GetFileSetFileByName do not inherit the
	// lookup.
	StringTableLookup func(offset int64, size uint64) (nameAt func(off uint64) string, err error)
}

// Open opens the named file using os.Open and prepares it for use as a Mach-O binary.
func Open(name string) (*File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	ff, err := NewFile(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	ff.closer = f
	return ff, nil
}

// Close closes the File.
// If the File was created using NewFile directly instead of Open,
// Close has no effect.
func (f *File) Close() error {
	var err error
	if f.closer != nil {
		err = f.closer.Close()
		f.closer = nil
	}
	return err
}

func (f *File) configureVMAddrConverter(vma types.VMAddrConverter) {
	if vma.Converter == nil {
		vma.Converter = f.convertToVMAddr
	}
	if vma.VMAddr2Offet == nil {
		vma.VMAddr2Offet = f.getOffset
	}
	if vma.Offet2VMAddr == nil {
		vma.Offet2VMAddr = f.getVMAddress
	}
	// The default section reader retains this pointer.
	*f.vma = vma
}

// NewFile creates a new File for accessing a Mach-O binary in an underlying reader.
// The Mach-O binary is expected to start at position 0 in the ReaderAt.
func NewFile(r io.ReaderAt, config ...FileConfig) (*File, error) {
	f := new(File)

	f.swift = make(map[uint64]any)
	f.swiftAutoDemangle = true

	f.vma = &types.VMAddrConverter{
		Converter:    f.convertToVMAddr,
		VMAddr2Offet: f.getOffset,
		Offet2VMAddr: f.getVMAddress,
	}
	f.sr = types.NewCustomSectionReader(r, f.vma, 0, 1<<63-1)
	f.cr = f.sr

	var cfg FileConfig
	if len(config) > 0 {
		cfg = config[0]
		f.configure(cfg)
	}

	if err := f.readMagic(r); err != nil {
		return nil, err
	}

	// Read entire file header.
	if err := binary.Read(f.sr, f.ByteOrder, &f.FileHeader); err != nil {
		return nil, fmt.Errorf("failed to parse header: %v", err)
	}

	if err := f.readLoads(r, cfg); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *File) configure(config FileConfig) {
	f.customAddressReader = config.SectionReader != nil ||
		config.CacheReader != nil || config.VMAddrConverter.VMAddr2Offet != nil
	f.customPointerConverter = config.VMAddrConverter.Converter != nil
	if config.SectionReader != nil {
		f.sr = config.SectionReader
		f.sr.Seek(config.Offset, io.SeekStart)
		f.cr = f.sr
	}
	if config.CacheReader != nil {
		f.cr = config.CacheReader
	}
	f.configureVMAddrConverter(config.VMAddrConverter)
	f.sharedCacheRelativeSelectorBaseVMAddress = config.RelativeSelectorBase
}

// readMagic reads and decodes the Mach magic to determine byte order and size.
// Magic32 and Magic64 differ only in the bottom bit.
func (f *File) readMagic(r io.ReaderAt) error {
	var ident [4]byte
	if _, err := r.ReadAt(ident[0:], 0); err != nil {
		return fmt.Errorf("failed to parse magic: %v", err)
	}
	be := binary.BigEndian.Uint32(ident[0:])
	le := binary.LittleEndian.Uint32(ident[0:])
	switch types.Magic32.Int() &^ 1 {
	case be &^ 1:
		f.ByteOrder = binary.BigEndian
		f.Magic = types.Magic(be)
	case le &^ 1:
		f.ByteOrder = binary.LittleEndian
		f.Magic = types.Magic(le)
	default:
		return &FormatError{0, "invalid magic number", nil}
	}
	return nil
}

// readLoads reads the load commands that config selects.
func (f *File) readLoads(r io.ReaderAt, config FileConfig) error {
	offset := int64(types.FileHeaderSize32)
	if f.Magic == types.Magic64 {
		offset = types.FileHeaderSize64
	}
	dat, err := saferio.ReadDataAt(r, uint64(f.SizeCommands), offset)
	if err != nil {
		return err
	}
	c := saferio.SliceCap[Load](uint64(f.NCommands))
	if c < 0 {
		return &FormatError{offset, "too many load commands", nil}
	}
	f.Loads = make([]Load, 0, c)
	for i := uint32(0); i < f.NCommands; i++ {
		cmd, siz, err := f.loadHeader(dat, offset)
		if err != nil {
			return err
		}
		offset += int64(siz)
		d := &loadDecoder{
			f: f, r: r, stringTableLookup: config.StringTableLookup,
			cmd: cmd, data: LoadBytes(dat[0:siz]), offset: offset,
		}
		if !config.wantsLoad(cmd) {
			d.excludeLoad()
		} else if err := d.addLoad(); err != nil {
			return err
		}
		dat = dat[siz:]
	}
	return nil
}

// loadHeader decodes the uint32 command and length with which each load command
// begins. dat has the load commands from offset on.
func (f *File) loadHeader(dat []byte, offset int64) (types.LoadCmd, uint32, error) {
	if len(dat) < 8 {
		return 0, 0, &FormatError{offset, "command block too small", nil}
	}
	cmd, siz := types.LoadCmd(f.ByteOrder.Uint32(dat[0:4])), f.ByteOrder.Uint32(dat[4:8])
	if siz < 8 || siz > uint32(len(dat)) {
		return 0, 0, &FormatError{offset, "invalid command block size", nil}
	}
	return cmd, siz, nil
}

func (config *FileConfig) wantsLoad(cmd types.LoadCmd) bool {
	if len(config.LoadIncluding) > 0 && !loadInSlice(cmd, config.LoadIncluding) {
		return false
	}
	return !loadInSlice(cmd, config.LoadExcluding)
}

// loadDecoder decodes one load command.
type loadDecoder struct {
	f                 *File
	r                 io.ReaderAt
	stringTableLookup func(int64, uint64) (func(uint64) string, error)
	cmd               types.LoadCmd
	data              LoadBytes
	offset            int64 // where the command ends, for FormatErrors
}

var loadDecoders = map[types.LoadCmd]func(*loadDecoder) (Load, error){
	types.LC_SEGMENT:    (*loadDecoder).segment32,
	types.LC_SEGMENT_64: (*loadDecoder).segment64,
	types.LC_SYMTAB:     (*loadDecoder).symtab,
	types.LC_DYSYMTAB:   (*loadDecoder).dysymtab,
	types.LC_THREAD:     (*loadDecoder).thread,
	types.LC_UNIXTHREAD: (*loadDecoder).unixThread,
	types.LC_LOADFVMLIB: (*loadDecoder).loadFvmlib,
	types.LC_IDFVMLIB:   (*loadDecoder).idFvmlib,
	types.LC_IDENT:      (*loadDecoder).ident,
	types.LC_FVMFILE:    (*loadDecoder).fvmFile,

	types.LC_PREBOUND_DYLIB:     (*loadDecoder).preboundDylib,
	types.LC_TWOLEVEL_HINTS:     (*loadDecoder).twolevelHints,
	types.LC_CODE_SIGNATURE:     (*loadDecoder).codeSignature,
	types.LC_SEGMENT_SPLIT_INFO: (*loadDecoder).splitInfo,
	types.LC_DATA_IN_CODE:       (*loadDecoder).dataInCode,
	types.LC_LINKER_OPTION:      (*loadDecoder).linkerOption,
	types.LC_NOTE:               (*loadDecoder).note,
	types.LC_BUILD_VERSION:      (*loadDecoder).buildVersion,
	types.LC_FILESET_ENTRY:      (*loadDecoder).filesetEntry,

	types.LC_SYMSEG: fixedLoad(func(b LoadBytes, c types.SymsegCmd) Load {
		return &SymSeg{b, c}
	}),
	types.LC_PREPAGE: fixedLoad(func(b LoadBytes, c types.PrePageCmd) Load {
		return &Prepage{b, c}
	}),
	types.LC_PREBIND_CKSUM: fixedLoad(func(b LoadBytes, c types.PrebindCksumCmd) Load {
		return &PrebindCheckSum{b, c}
	}),
	types.LC_UUID: fixedLoad(func(b LoadBytes, c types.UUIDCmd) Load {
		return &UUID{b, c}
	}),
	types.LC_MAIN: fixedLoad(func(b LoadBytes, c types.EntryPointCmd) Load {
		return &EntryPoint{b, c}
	}),
	types.LC_SOURCE_VERSION: fixedLoad(func(b LoadBytes, c types.SourceVersionCmd) Load {
		return &SourceVersion{b, c}
	}),
	types.LC_ENCRYPTION_INFO: fixedLoad(func(b LoadBytes, c types.EncryptionInfoCmd) Load {
		return &EncryptionInfo{b, c}
	}),
	types.LC_ENCRYPTION_INFO_64: fixedLoad(func(b LoadBytes, c types.EncryptionInfo64Cmd) Load {
		return &EncryptionInfo64{b, c}
	}),
	types.LC_ROUTINES: fixedLoad(func(b LoadBytes, c types.RoutinesCmd) Load {
		return &Routines{b, c}
	}),
	types.LC_ROUTINES_64: fixedLoad(func(b LoadBytes, c types.Routines64Cmd) Load {
		return &Routines64{b, c}
	}),
	types.LC_SEP_CACHE_SLIDE: fixedLoad(func(b LoadBytes, c types.SepCacheSlideCmd) Load {
		return &SepCacheSlide{b, c}
	}),
	types.LC_DYLD_INFO: fixedLoad(func(b LoadBytes, c types.DyldInfoCmd) Load {
		return &DyldInfo{b, c}
	}),
	types.LC_DYLD_INFO_ONLY: fixedLoad(func(b LoadBytes, c types.DyldInfoCmd) Load {
		return &DyldInfoOnly{DyldInfo{b, c}}
	}),

	types.LC_VERSION_MIN_MACOSX: versionMin(func(v VersionMin) Load {
		return &VersionMinMacOSX{v}
	}),
	types.LC_VERSION_MIN_IPHONEOS: versionMin(func(v VersionMin) Load {
		return &VersionMiniPhoneOS{v}
	}),
	types.LC_VERSION_MIN_TVOS: versionMin(func(v VersionMin) Load {
		return &VersionMinTvOS{v}
	}),
	types.LC_VERSION_MIN_WATCHOS: versionMin(func(v VersionMin) Load {
		return &VersionMinWatchOS{v}
	}),

	types.LC_FUNCTION_STARTS: linkEditData(func(l LinkEditData) Load {
		return &FunctionStarts{l}
	}),
	types.LC_DYLIB_CODE_SIGN_DRS: linkEditData(func(l LinkEditData) Load {
		return &DylibCodeSignDrs{l}
	}),
	types.LC_LINKER_OPTIMIZATION_HINT: linkEditData(func(l LinkEditData) Load {
		return &LinkerOptimizationHint{l}
	}),
	types.LC_DYLD_EXPORTS_TRIE: linkEditData(func(l LinkEditData) Load {
		return &DyldExportsTrie{l}
	}),
	types.LC_DYLD_CHAINED_FIXUPS: linkEditData(func(l LinkEditData) Load {
		return &DyldChainedFixups{l}
	}),
	types.LC_ATOM_INFO: linkEditData(func(l LinkEditData) Load {
		return &AtomInfo{l}
	}),
	types.LC_FUNCTION_VARIANTS: linkEditData(func(l LinkEditData) Load {
		return &FunctionVariants{LinkEditData: l}
	}),
	types.LC_FUNCTION_VARIANT_FIXUPS: linkEditData(func(l LinkEditData) Load {
		return &FunctionVariantFixups{LinkEditData: l}
	}),
	types.LC_LAZY_LOAD_DYLIB_INFO: linkEditData(func(l LinkEditData) Load {
		return &LazyLoadDylibInfo{LinkEditData: l}
	}),
	types.LC_SEP_UNKNOWN_2: linkEditData(func(l LinkEditData) Load {
		return &SepUnknown2{l}
	}),
	types.LC_SEP_UNKNOWN_3: linkEditData(func(l LinkEditData) Load {
		return &SepUnknown3{l}
	}),

	types.LC_LOAD_DYLIB: usedDylib("invalid name in dynamic library command",
		func(d Dylib) Load { return &LoadDylib{d} }),
	types.LC_LOAD_WEAK_DYLIB: usedDylib("invalid name in weak dynamic library command",
		func(d Dylib) Load { return &WeakDylib{d} }),
	types.LC_REEXPORT_DYLIB: usedDylib("invalid name in dynamic library command",
		func(d Dylib) Load { return &ReExportDylib{d} }),
	types.LC_LOAD_UPWARD_DYLIB: usedDylib("invalid name in load upward dylib command",
		func(d Dylib) Load { return &UpwardDylib{d} }),
	types.LC_ID_DYLIB: dylib("invalid name in dynamic library ident command",
		func(d Dylib) Load { return &IDDylib{d} }),
	types.LC_LAZY_LOAD_DYLIB: dylib("invalid name in lazy load dylib command",
		func(d Dylib) Load { return &LazyLoadDylib{d} }),

	types.LC_LOAD_DYLINKER: dylinker("invalid name in load dylinker command",
		func(d Dylinker) Load { return &LoadDylinker{d} }),
	types.LC_ID_DYLINKER: dylinker("invalid name in load dylinker command",
		func(d Dylinker) Load { return &DylinkerID{d} }),
	types.LC_DYLD_ENVIRONMENT: dylinker("invalid name in dyld environment command",
		func(d Dylinker) Load { return &DyldEnvironment{d} }),

	types.LC_SUB_FRAMEWORK: stringLoad("invalid framework in sub-framework command",
		func(b LoadBytes, c types.SubFrameworkCmd) (Load, uint32, *string) {
			l := &SubFramework{LoadBytes: b, SubFrameworkCmd: c}
			return l, c.FrameworkOffset, &l.Framework
		}),
	types.LC_SUB_UMBRELLA: stringLoad("invalid framework in sub-umbrella command",
		func(b LoadBytes, c types.SubUmbrellaCmd) (Load, uint32, *string) {
			l := &SubUmbrella{LoadBytes: b, SubUmbrellaCmd: c}
			return l, c.UmbrellaOffset, &l.Umbrella
		}),
	types.LC_SUB_CLIENT: stringLoad("invalid path in sub client command",
		func(b LoadBytes, c types.SubClientCmd) (Load, uint32, *string) {
			l := &SubClient{LoadBytes: b, SubClientCmd: c}
			return l, c.ClientOffset, &l.Name
		}),
	types.LC_SUB_LIBRARY: stringLoad("invalid framework in sub-library command",
		func(b LoadBytes, c types.SubLibraryCmd) (Load, uint32, *string) {
			l := &SubLibrary{LoadBytes: b, SubLibraryCmd: c}
			return l, c.LibraryOffset, &l.Library
		}),
	types.LC_RPATH: stringLoad("invalid path in rpath command",
		func(b LoadBytes, c types.RpathCmd) (Load, uint32, *string) {
			l := &Rpath{LoadBytes: b, RpathCmd: c}
			return l, c.PathOffset, &l.Path
		}),
	types.LC_TARGET_TRIPLE: stringLoad("invalid target in target triple command",
		func(b LoadBytes, c types.TargetTripleCmd) (Load, uint32, *string) {
			l := &TargetTriple{LoadBytes: b, TargetTripleCmd: c}
			return l, c.TargetOffset, &l.Target
		}),
}

func (d *loadDecoder) addLoad() error {
	load, err := d.decode()
	if err != nil {
		return err
	}
	d.f.Loads = append(d.f.Loads, load)
	if s, ok := load.(*Segment); ok {
		d.f.allSegments = append(d.f.allSegments, s)
	}
	return nil
}

// excludeLoad keeps the extent of a segment that FileConfig leaves out, because
// chained fixups refer to segments by index and must stay inside them.
func (d *loadDecoder) excludeLoad() {
	if d.cmd != types.LC_SEGMENT && d.cmd != types.LC_SEGMENT_64 {
		return
	}
	d.f.allSegments = append(d.f.allSegments, &Segment{SegmentHeader: d.segmentExtent()})
	d.f.segmentsExcluded = true
}

// segmentExtent decodes only the extent of a segment command. An excluded command
// may be malformed, so an invalid extent is not an error. It is empty instead, and
// no fixup fits in it.
func (d *loadDecoder) segmentExtent() SegmentHeader {
	var extent SegmentHeader
	var err error
	if d.cmd == types.LC_SEGMENT {
		var seg types.Segment32
		_, err = d.readCmd(&seg)
		extent.Offset, extent.Filesz = uint64(seg.Offset), uint64(seg.Filesz)
		extent.Memsz = uint64(seg.Memsz)
	} else {
		var seg types.Segment64
		_, err = d.readCmd(&seg)
		extent.Offset, extent.Filesz, extent.Memsz = seg.Offset, seg.Filesz, seg.Memsz
	}
	if err != nil || int64(extent.Offset) < 0 || int64(extent.Filesz) < 0 {
		return SegmentHeader{}
	}
	return extent
}

func (d *loadDecoder) decode() (Load, error) {
	if decode, ok := loadDecoders[d.cmd]; ok {
		return decode(d)
	}
	log.Printf("found NEW load command: %s (please let the author know via "+
		"https://github.com/blacktop/go-macho/issues)", d.cmd)
	return LoadCmdBytes{d.cmd, d.data}, nil
}

// readCmd decodes the fixed part of the load command into cmd, and returns a
// reader of the rest.
func (d *loadDecoder) readCmd(cmd any) (*bytes.Reader, error) {
	b := bytes.NewReader(d.data)
	if err := binary.Read(b, d.f.ByteOrder, cmd); err != nil {
		return nil, fmt.Errorf("failed to read %s: %v", d.cmd, err)
	}
	return b, nil
}

// stringAt returns the string at offset in the load command.
func (d *loadDecoder) stringAt(offset uint32, invalid string) (string, error) {
	if offset >= uint32(len(d.data)) {
		return "", &FormatError{d.offset, invalid, offset}
	}
	return cstring(d.data[offset:]), nil
}

// fixedLoad decodes a load command that is only a Cmd.
func fixedLoad[Cmd any](load func(LoadBytes, Cmd) Load) func(*loadDecoder) (Load, error) {
	return func(d *loadDecoder) (Load, error) {
		var cmd Cmd
		if _, err := d.readCmd(&cmd); err != nil {
			return nil, err
		}
		return load(d.data, cmd), nil
	}
}

// stringLoad decodes a load command that is a Cmd and one string. load returns
// the string's offset and where to store it.
func stringLoad[Cmd any](
	invalid string, load func(LoadBytes, Cmd) (Load, uint32, *string),
) func(*loadDecoder) (Load, error) {
	return func(d *loadDecoder) (Load, error) {
		var cmd Cmd
		if _, err := d.readCmd(&cmd); err != nil {
			return nil, err
		}
		l, offset, str := load(d.data, cmd)
		var err error
		if *str, err = d.stringAt(offset, invalid); err != nil {
			return nil, err
		}
		return l, nil
	}
}

func linkEditData(load func(LinkEditData) Load) func(*loadDecoder) (Load, error) {
	return fixedLoad(func(b LoadBytes, cmd types.LinkEditDataCmd) Load {
		return load(LinkEditData{b, cmd})
	})
}

func versionMin(load func(VersionMin) Load) func(*loadDecoder) (Load, error) {
	return fixedLoad(func(b LoadBytes, cmd types.VersionMinCmd) Load {
		return load(VersionMin{b, cmd})
	})
}

func dylinker(invalid string, load func(Dylinker) Load) func(*loadDecoder) (Load, error) {
	return func(d *loadDecoder) (Load, error) {
		l := Dylinker{LoadBytes: d.data}
		if _, err := d.readCmd(&l.DylinkerCmd); err != nil {
			return nil, err
		}
		var err error
		if l.Name, err = d.stringAt(l.NameOffset, invalid); err != nil {
			return nil, err
		}
		return load(l), nil
	}
}

func dylib(invalid string, load func(Dylib) Load) func(*loadDecoder) (Load, error) {
	return func(d *loadDecoder) (Load, error) {
		l, err := d.dylib(invalid)
		if err != nil {
			return nil, err
		}
		return load(l), nil
	}
}

// usedDylib decodes a dylib_command that can also be a dylib_use_command.
func usedDylib(invalid string, load func(Dylib) Load) func(*loadDecoder) (Load, error) {
	return func(d *loadDecoder) (Load, error) {
		l, err := d.dylib(invalid)
		if err != nil {
			return nil, err
		}
		l.setDylibUseFlags(d.data, d.f.ByteOrder)
		return load(l), nil
	}
}

func (d *loadDecoder) dylib(invalid string) (Dylib, error) {
	l := Dylib{LoadBytes: d.data}
	if _, err := d.readCmd(&l.DylibCmd); err != nil {
		return l, err
	}
	var err error
	l.Name, err = d.stringAt(l.NameOffset, invalid)
	return l, err
}

func (d *loadDecoder) segment32() (Load, error) {
	var seg types.Segment32
	b, err := d.readCmd(&seg)
	if err != nil {
		return nil, err
	}
	s := &Segment{LoadBytes: d.data, SegmentHeader: SegmentHeader{
		LoadCmd: d.cmd, Len: seg.Len, Name: cstring(seg.Name[0:]),
		Addr: uint64(seg.Addr), Memsz: uint64(seg.Memsz),
		Offset: uint64(seg.Offset), Filesz: uint64(seg.Filesz),
		Maxprot: seg.Maxprot, Prot: seg.Prot, Nsect: seg.Nsect, Flag: seg.Flag,
		Firstsect: uint32(len(d.f.Sections)),
	}}
	for i := uint32(0); i < s.Nsect; i++ {
		var sh types.Section32
		if err := binary.Read(b, d.f.ByteOrder, &sh); err != nil {
			return nil, fmt.Errorf("failed to read Section32: %v", err)
		}
		if err := d.addSection(s, &types.Section{SectionHeader: types.SectionHeader{
			Type: 32, Name: cstring(sh.Name[0:]), Seg: cstring(sh.Seg[0:]),
			Addr: uint64(sh.Addr), Size: uint64(sh.Size), Offset: sh.Offset, Align: sh.Align,
			Reloff: sh.Reloff, Nreloc: sh.Nreloc, Flags: sh.Flags,
			Reserved1: sh.Reserve1, Reserved2: sh.Reserve2,
		}}); err != nil {
			return nil, fmt.Errorf("failed to pushSection32: %v", err)
		}
	}
	return d.segment(s)
}

func (d *loadDecoder) segment64() (Load, error) {
	var seg types.Segment64
	b, err := d.readCmd(&seg)
	if err != nil {
		return nil, err
	}
	s := &Segment{LoadBytes: d.data, SegmentHeader: SegmentHeader{
		LoadCmd: d.cmd, Len: seg.Len, Name: cstring(seg.Name[0:]),
		Addr: seg.Addr, Memsz: seg.Memsz, Offset: seg.Offset, Filesz: seg.Filesz,
		Maxprot: seg.Maxprot, Prot: seg.Prot, Nsect: seg.Nsect, Flag: seg.Flag,
		Firstsect: uint32(len(d.f.Sections)),
	}}
	for i := uint32(0); i < s.Nsect; i++ {
		var sh types.Section64
		if err := binary.Read(b, d.f.ByteOrder, &sh); err != nil {
			return nil, fmt.Errorf("failed to read Section64: %v", err)
		}
		if err := d.addSection(s, &types.Section{SectionHeader: types.SectionHeader{
			Type: 64, Name: cstring(sh.Name[0:]), Seg: cstring(sh.Seg[0:]),
			Addr: sh.Addr, Size: sh.Size, Offset: sh.Offset, Align: sh.Align,
			Reloff: sh.Reloff, Nreloc: sh.Nreloc, Flags: sh.Flags,
			Reserved1: sh.Reserve1, Reserved2: sh.Reserve2, Reserved3: sh.Reserve3,
		}}); err != nil {
			return nil, fmt.Errorf("failed to pushSection64: %v", err)
		}
	}
	return d.segment(s)
}

func (d *loadDecoder) addSection(s *Segment, sh *types.Section) error {
	cr := d.f.cr
	sh.SetReaders(cr, s.sectionReader(cr, sh))
	if err := d.f.pushSection(sh, cr); err != nil {
		return err
	}
	s.sections = append(s.sections, sh)
	return nil
}

func (d *loadDecoder) segment(s *Segment) (Load, error) {
	if int64(s.Offset) < 0 {
		return nil, &FormatError{d.offset, "invalid section offset", s.Offset}
	}
	if int64(s.Filesz) < 0 {
		return nil, &FormatError{d.offset, "invalid section file size", s.Filesz}
	}
	s.sr = io.NewSectionReader(d.r, int64(s.Offset), int64(s.Filesz))
	s.ReaderAt = d.f.sr
	return s, nil
}

func (d *loadDecoder) symtab() (Load, error) {
	var hdr types.SymtabCmd
	if _, err := d.readCmd(&hdr); err != nil {
		return nil, err
	}
	nameAt, err := d.symbolNames(&hdr)
	if err != nil {
		return nil, err
	}
	symsz := uint64(12)
	if d.f.Magic == types.Magic64 {
		symsz = 16
	}
	symdat, err := saferio.ReadDataAt(d.f.cr, uint64(hdr.Nsyms)*symsz, int64(hdr.Symoff))
	if err != nil {
		return nil, fmt.Errorf("failed to read data at Symoff=%#x; %v", hdr.Symoff, err)
	}
	st, err := d.f.parseSymtab(symdat, nameAt, d.data, &hdr, d.offset)
	if err != nil {
		return nil, fmt.Errorf("failed to read parseSymtab: %w", err)
	}
	st.LoadBytes = d.data
	st.LoadCmd = d.cmd
	d.f.Symtab = st
	return st, nil
}

// symbolNames returns the function that parseSymtab gets the names from.
func (d *loadDecoder) symbolNames(hdr *types.SymtabCmd) (func(uint64) string, error) {
	if d.stringTableLookup != nil {
		nameAt, err := d.stringTableLookup(int64(hdr.Stroff), uint64(hdr.Strsize))
		if err != nil {
			return nil, fmt.Errorf("failed to look up string table at Stroff=%#x; %w",
				hdr.Stroff, err)
		}
		if nameAt != nil {
			return nameAt, nil
		}
	}
	// no lookup configured, or it declined this table
	strtab, err := saferio.ReadDataAt(d.f.cr, uint64(hdr.Strsize), int64(hdr.Stroff))
	if err != nil {
		return nil, fmt.Errorf("failed to read data at Stroff=%#x; %v", hdr.Stroff, err)
	}
	return func(off uint64) string { return cstring(strtab[off:]) }, nil
}

// TODO: parse DylibTableOfContents if Ntoc > 0
// TODO: parse DylibModule if Nmodtab > 0
// TODO: parse DylibReference if Nextrefsyms > 0
// TODO: parse RelocInfo if Nlocrel > 0
func (d *loadDecoder) dysymtab() (Load, error) {
	st := &Dysymtab{LoadBytes: d.data}
	if _, err := d.readCmd(&st.DysymtabCmd); err != nil {
		return nil, err
	}
	if d.f.Symtab == nil {
		return nil, &FormatError{d.offset,
			"dynamic symbol table seen before any ordinary symbol table", nil}
	}
	if _, err := undefinedSymbols(d.f.Symtab.Syms, &st.DysymtabCmd); err != nil {
		return nil, &FormatError{d.offset, err.Error(), nil}
	}
	dat, err := saferio.ReadDataAt(d.f.cr, uint64(st.Nindirectsyms)*4, int64(st.Indirectsymoff))
	if err != nil {
		return nil, fmt.Errorf("failed to read data at Indirectsymoff @ %#x: %w",
			st.Indirectsymoff, err)
	}
	st.IndirectSyms = make([]uint32, st.Nindirectsyms)
	if err := binary.Read(bytes.NewReader(dat), d.f.ByteOrder, st.IndirectSyms); err != nil {
		return nil, fmt.Errorf("failed to read Nindirectsyms: %v", err)
	}
	d.f.Dysymtab = st
	return st, nil
}

func (d *loadDecoder) thread() (Load, error) {
	l, err := d.threadStates()
	if err != nil {
		return nil, err
	}
	return l, nil
}

func (d *loadDecoder) unixThread() (Load, error) {
	l, err := d.threadStates()
	if err != nil {
		return nil, err
	}
	return &UnixThread{*l}, nil
}

func (d *loadDecoder) threadStates() (*Thread, error) {
	l := &Thread{LoadBytes: d.data, bo: d.f.ByteOrder}
	b, err := d.readCmd(&l.ThreadCmd)
	if err != nil {
		return nil, err
	}
	l.IsArm = d.f.isArm() || d.f.isArm64() || d.f.isArm64e()
	for b.Len() > 0 {
		thread, err := d.threadState(b)
		if err != nil {
			return nil, err
		}
		l.Threads = append(l.Threads, thread)
	}
	return l, nil
}

func (d *loadDecoder) threadState(b *bytes.Reader) (types.ThreadState, error) {
	var thread types.ThreadState
	if err := binary.Read(b, d.f.ByteOrder, &thread.Flavor); err != nil {
		return thread, fmt.Errorf("failed to read %s flavor: %v", d.cmd, err)
	}
	if err := binary.Read(b, d.f.ByteOrder, &thread.Count); err != nil {
		return thread, fmt.Errorf("failed to read %s count: %v", d.cmd, err)
	}
	size := uint64(thread.Count) * 4
	if size > uint64(b.Len()) {
		return thread, fmt.Errorf("failed to read %s state struct data: "+
			"%d words take %d bytes but the command has %d left",
			d.cmd, thread.Count, size, b.Len())
	}
	thread.Data = make([]byte, size)
	if _, err := io.ReadFull(b, thread.Data); err != nil {
		return thread, fmt.Errorf("failed to read %s state struct data: %v", d.cmd, err)
	}
	return thread, nil
}

func (d *loadDecoder) fvmlib() (LoadFvmlib, error) {
	l := LoadFvmlib{LoadBytes: d.data}
	if _, err := d.readCmd(&l.LoadFvmLibCmd); err != nil {
		return l, err
	}
	var err error
	l.Name, err = d.stringAt(l.NameOffset, fmt.Sprintf("invalid name in %s command", d.cmd))
	return l, err
}

func (d *loadDecoder) loadFvmlib() (Load, error) {
	l, err := d.fvmlib()
	if err != nil {
		return nil, err
	}
	return &l, nil
}

func (d *loadDecoder) idFvmlib() (Load, error) {
	l, err := d.fvmlib()
	if err != nil {
		return nil, err
	}
	return &IDFvmlib{l}, nil
}

func (d *loadDecoder) ident() (Load, error) {
	l := &Ident{LoadBytes: d.data}
	if _, err := d.readCmd(&l.IdentCmd); err != nil {
		return nil, err
	}
	data := d.data[binary.Size(l.IdentCmd):]
	if len(data) > 0 && data[len(data)-1] != 0 {
		return nil, &FormatError{d.offset, "unterminated string in LC_IDENT command", nil}
	}
	data = bytes.TrimRight(data, "\x00")
	for len(data) > 0 {
		str, rest, _ := bytes.Cut(data, []byte{0})
		l.StrTable = append(l.StrTable, string(str))
		data = rest
	}
	return l, nil
}

func (d *loadDecoder) fvmFile() (Load, error) {
	l := &FvmFile{LoadBytes: d.data}
	if _, err := d.readCmd(&l.FvmFileCmd); err != nil {
		return nil, err
	}
	var err error
	l.Name, err = d.stringAt(l.NameOffset, "invalid name in LC_FVMFILE command")
	if err != nil {
		return nil, err
	}
	return l, nil
}

func (d *loadDecoder) preboundDylib() (Load, error) {
	l := &PreboundDylib{LoadBytes: d.data}
	if _, err := d.readCmd(&l.PreboundDylibCmd); err != nil {
		return nil, err
	}
	var err error
	l.Name, err = d.stringAt(l.NameOffset, "invalid name in LC_PREBOUND_DYLIB command")
	if err != nil {
		return nil, err
	}
	modulesStart := uint64(l.LinkedModulesOffset)
	modulesSize := (uint64(l.NumModules) + 7) / 8
	if !preboundDylibRangeValid(modulesStart, modulesSize, 0, uint64(len(d.data))) {
		return nil, &FormatError{
			d.offset, "invalid linked modules in LC_PREBOUND_DYLIB command", l.LinkedModulesOffset,
		}
	}
	l.LinkedModulesBitVector = string(d.data[modulesStart : modulesStart+modulesSize])
	if err := l.validateLayout(l.PreboundDylibCmd); err != nil {
		return nil, &FormatError{d.offset, err.Error(), nil}
	}
	return l, nil
}

func (d *loadDecoder) twolevelHints() (Load, error) {
	l := &TwolevelHints{LoadBytes: d.data}
	b, err := d.readCmd(&l.TwolevelHintsCmd)
	if err != nil {
		return nil, err
	}
	if size := uint64(l.NumHints) * 4; size > uint64(b.Len()) {
		return nil, fmt.Errorf("failed to read hints data: "+
			"%d hints take %d bytes but the command has %d left", l.NumHints, size, b.Len())
	}
	l.Hints = make([]types.TwolevelHint, l.NumHints)
	if err := binary.Read(b, d.f.ByteOrder, &l.Hints); err != nil {
		return nil, fmt.Errorf("failed to read hints data: %v", err)
	}
	return l, nil
}

func (d *loadDecoder) codeSignature() (Load, error) {
	l := &CodeSignature{LoadBytes: d.data}
	if _, err := d.readCmd(&l.CodeSignatureCmd); err != nil {
		return nil, err
	}
	csdat, err := d.f.readPayload(uint64(l.Offset), uint64(l.Size))
	if err != nil {
		return nil, fmt.Errorf("failed to read CS data at offset=%#x; %v", l.Offset, err)
	}
	cs, err := codesign.ParseCodeSignature(csdat)
	if err != nil {
		return nil, fmt.Errorf("failed to ParseCodeSignature: %v", err)
	}
	l.CodeSignature = *cs
	return l, nil
}

func (d *loadDecoder) splitInfo() (Load, error) {
	l := &SplitInfo{LoadBytes: d.data}
	if _, err := d.readCmd(&l.SegmentSplitInfoCmd); err != nil {
		return nil, err
	}
	if l.Size > 0 {
		ldat, err := d.f.readPayload(uint64(l.Offset), uint64(l.Size))
		if err != nil {
			return nil, fmt.Errorf("failed to read SplitInfo data at offset=%#x; %v",
				l.Offset, err)
		}
		l.Version = ldat[0]
	}
	return l, nil
}

func (d *loadDecoder) dataInCode() (Load, error) {
	l := &DataInCode{LoadBytes: d.data}
	if _, err := d.readCmd(&l.DataInCodeCmd); err != nil {
		return nil, err
	}
	ldat, err := d.f.readPayload(uint64(l.Offset), uint64(l.Size))
	if err != nil {
		return nil, fmt.Errorf("failed to read DataInCode data at offset=%#x; %v", l.Offset, err)
	}
	l.Entries = make([]types.DataInCodeEntry, len(ldat)/binary.Size(types.DataInCodeEntry{}))
	if err := binary.Read(bytes.NewReader(ldat), d.f.ByteOrder, &l.Entries); err != nil {
		return nil, fmt.Errorf("failed to read LC_DATA_IN_CODE entries: %v", err)
	}
	return l, nil
}

func (d *loadDecoder) linkerOption() (Load, error) {
	l := &LinkerOption{LoadBytes: d.data}
	if _, err := d.readCmd(&l.LinkerOptionCmd); err != nil {
		return nil, err
	}
	data := d.data[binary.Size(l.LinkerOptionCmd):]
	for i := uint32(0); i < l.Count; i++ {
		option, rest, ok := bytes.Cut(data, []byte{0})
		if !ok {
			return nil, &FormatError{d.offset, "unterminated option in LC_LINKER_OPTION command", i}
		}
		l.Options = append(l.Options, string(option))
		data = rest
	}
	return l, nil
}

func (d *loadDecoder) note() (Load, error) {
	l := &Note{LoadBytes: d.data, bo: d.f.ByteOrder}
	if _, err := d.readCmd(&l.NoteCmd); err != nil {
		return nil, err
	}
	var err error
	if l.Data, err = d.f.readPayload(l.Offset, l.Size); err != nil {
		return nil, fmt.Errorf("failed to read Note data at offset=%#x; %v", l.Offset, err)
	}
	return l, nil
}

func (d *loadDecoder) buildVersion() (Load, error) {
	l := &BuildVersion{LoadBytes: d.data}
	b, err := d.readCmd(&l.BuildVersionCmd)
	if err != nil {
		return nil, err
	}
	for i := uint32(0); i < l.NumTools; i++ {
		var tool types.BuildVersionTool
		if err := binary.Read(b, d.f.ByteOrder, &tool); err != nil {
			return nil, fmt.Errorf("failed to read LC_BUILD_VERSION buildTool: %v", err)
		}
		l.Tools = append(l.Tools, tool)
	}
	return l, nil
}

func (d *loadDecoder) filesetEntry() (Load, error) {
	l := &FilesetEntry{LoadBytes: d.data}
	if _, err := d.readCmd(&l.FilesetEntryCmd); err != nil {
		return nil, err
	}
	var err error
	l.EntryID, err = d.stringAt(l.EntryIdOffset, "invalid name in load fileset entry command")
	if err != nil {
		return nil, err
	}
	return l, nil
}

// readPayload reads the size bytes that a load command declares at offset.
func (f *File) readPayload(offset, size uint64) ([]byte, error) {
	if offset > math.MaxInt64 {
		return nil, fmt.Errorf("offset %#x overflows a file offset", offset)
	}
	data, err := saferio.ReadDataAt(f.cr, size, int64(offset))
	if err != nil {
		return nil, fmt.Errorf("%#x bytes at offset %#x: %v", size, offset, err)
	}
	return data, nil
}

// parseSymtab decodes the nlist entries in symdat. nameAt returns the name at
// an offset into the string table, without its NUL; it is only ever called
// with offsets below hdr.Strsize, and any name it returns that would extend
// past the table is rejected here.
func (f *File) parseSymtab(symdat []byte, nameAt func(uint64) string, cmddat []byte, hdr *types.SymtabCmd, offset int64) (*Symtab, error) {
	bo := f.ByteOrder
	c := saferio.SliceCap[Symbol](uint64(hdr.Nsyms))
	if c < 0 {
		return nil, &FormatError{offset, "too many symbols", nil}
	}
	strsize := uint64(hdr.Strsize)
	// boundedName is the one place names come from: it applies the LC_SYMTAB
	// bounds regardless of who supplied nameAt.
	boundedName := func(off uint64) (string, error) {
		if off >= strsize {
			return "", nil
		}
		s := nameAt(off)
		if uint64(len(s)) > strsize-off {
			return "", &FormatError{offset, fmt.Sprintf("symbol name at string table offset %#x extends past Strsize=%#x", off, strsize), nil}
		}
		return s, nil
	}
	symtab := make([]Symbol, 0, c)
	goBinary := false
	for _, s := range f.Sections {
		if s.Name == "__gopclntab" || s.Name == "__go_buildinfo" || s.Name == "__gosymtab" {
			goBinary = true
		}
	}
	b := bytes.NewReader(symdat)
	for i := 0; i < int(hdr.Nsyms); i++ {
		var n types.Nlist64
		if f.Magic == types.Magic64 {
			if err := binary.Read(b, bo, &n); err != nil {
				return nil, fmt.Errorf("failed to read Symtab magic: %v", err)
			}
		} else {
			var n32 types.Nlist32
			if err := binary.Read(b, bo, &n32); err != nil {
				return nil, fmt.Errorf("failed to read Symtab nlist32: %v", err)
			}
			n.Name = n32.Name
			n.Type = n32.Type
			n.Sect = n32.Sect
			n.Desc = n32.Desc
			n.Value = uint64(n32.Value)
		}
		name, err := boundedName(uint64(n.Name))
		if err != nil {
			return nil, err
		}
		// We add "_" to Go symbols. Strip it here. See issue 33808.
		// Only Go binaries: Apple toolchains emit names like _foo.cold.1.
		if goBinary && strings.Contains(name, ".") && name[0] == '_' {
			name = name[1:]
		}
		var indirectName string
		if n.Type.IsIndirectSym() {
			if indirectName, err = boundedName(n.Value); err != nil {
				return nil, err
			}
			if goBinary && strings.Contains(indirectName, ".") && indirectName[0] == '_' {
				indirectName = indirectName[1:]
			}
		}
		symtab = append(symtab, Symbol{
			Name:         name,
			IndirectName: indirectName,
			Type:         n.Type,
			Sect:         n.Sect,
			Desc:         n.Desc,
			Value:        n.Value,
		})
	}
	st := new(Symtab)
	st.LoadBytes = LoadBytes(cmddat)
	st.Symoff = hdr.Symoff
	st.Nsyms = hdr.Nsyms
	st.Stroff = hdr.Stroff
	st.Strsize = hdr.Strsize
	st.Len = hdr.Len
	st.Syms = symtab
	return st, nil
}

func (f *File) pushSection(sh *types.Section, r io.ReaderAt) error {
	f.Sections = append(f.Sections, sh)

	if sh.Nreloc > 0 {
		reldat, err := saferio.ReadDataAt(r, uint64(sh.Nreloc)*8, int64(sh.Reloff))
		if err != nil {
			return fmt.Errorf("failed to read data at Reloff @ %#x: %w", int64(sh.Reloff), err)
		}
		b := bytes.NewReader(reldat)

		bo := f.ByteOrder

		sh.Relocs = make([]types.Reloc, sh.Nreloc)
		for i := range sh.Relocs {
			rel := &sh.Relocs[i]

			var ri types.RelocInfo
			if err := binary.Read(b, bo, &ri); err != nil {
				return fmt.Errorf("failed to read types.RelocInfo: %w", err)
			}

			if ri.Addr&(1<<31) != 0 { // scattered
				rel.Addr = ri.Addr & (1<<24 - 1)
				rel.Type = uint8((ri.Addr >> 24) & (1<<4 - 1))
				rel.Len = uint8((ri.Addr >> 28) & (1<<2 - 1))
				rel.Pcrel = ri.Addr&(1<<30) != 0
				rel.Value = ri.Symnum
				rel.Scattered = true
			} else {
				switch bo {
				case binary.LittleEndian:
					rel.Addr = ri.Addr
					rel.Value = ri.Symnum & (1<<24 - 1)
					rel.Pcrel = ri.Symnum&(1<<24) != 0
					rel.Len = uint8((ri.Symnum >> 25) & (1<<2 - 1))
					rel.Extern = ri.Symnum&(1<<27) != 0
					rel.Type = uint8((ri.Symnum >> 28) & (1<<4 - 1))
				case binary.BigEndian:
					rel.Addr = ri.Addr
					rel.Value = ri.Symnum >> 8
					rel.Pcrel = ri.Symnum&(1<<7) != 0
					rel.Len = uint8((ri.Symnum >> 5) & (1<<2 - 1))
					rel.Extern = ri.Symnum&(1<<4) != 0
					rel.Type = uint8(ri.Symnum & (1<<4 - 1))
				default:
					panic("unreachable")
				}
			}
		}
	}

	return nil
}

func cstring(b []byte) string {
	i := bytes.IndexByte(b, 0)
	if i == -1 {
		i = len(b)
	}
	return string(b[0:i])
}

func readString(r io.Reader) (string, error) {
	var b [1]byte
	var str strings.Builder

	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return str.String(), err
		}

		if b[0] == '\x00' {
			return str.String(), nil
		}

		str.WriteRune(rune(b[0]))
	}
}

func (f *File) is64bit() bool { return f.FileHeader.Magic == types.Magic64 }
func (f *File) isArm() bool   { return f.CPU == types.CPUArm }
func (f *File) isArm64() bool { return f.CPU == types.CPUArm64 || f.CPU == types.CPUArm6432 }
func (f *File) isArm64e() bool {
	return f.CPU == types.CPUArm64 && f.SubCPU.HasArm64E()
}

func (f *File) pointerSize() uint64 {
	if f.is64bit() {
		return 8
	}
	return 4
}

// pageSize returns the VM page size for the binary's CPU architecture.
func (f *File) pageSize() uint64 {
	if f.has16KPages() {
		return 0x4000
	}
	return 0x1000
}

func (f *File) symbolSize() int {
	if f.is64bit() {
		return binary.Size(types.Nlist64{})
	}
	return binary.Size(types.Nlist32{})
}

func (f *File) has16KPages() bool {
	switch f.CPU {
	case types.CPUArm64, types.CPUArm6432:
		return true
	case types.CPUArm:
		if f.Type != types.MH_KEXT_BUNDLE {
			return false
		}
		return f.SubCPU == types.CPUSubtypeArmV7K
	default:
		return false
	}
}

func (f *File) preferredLoadAddress() uint64 {
	if text := f.Segment("__TEXT"); text != nil {
		return text.Addr
	}
	return 0
}

// addrReaderAt adapts a MachoReader's ReadAtAddr into io.ReaderAt,
// translating offset-based reads into virtual-address-based reads.
// This ensures Section.Data() resolves the correct DSC subcache for
// each read rather than always hitting the LINKEDIT subcache.
type addrReaderAt struct {
	r    types.MachoReader
	addr uint64
}

func (a *addrReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if err := checkAddrRange(a.addr, uint64(off)+uint64(len(p))); err != nil {
		return 0, err
	}
	return a.r.ReadAtAddr(p, a.addr+uint64(off))
}

// readAddrRange reads size bytes at addr. It can read them in several parts,
// each through its own address. An empty range needs no data, so it can also
// start where its segment ends.
func (f *File) readAddrRange(addr, size uint64) ([]byte, error) {
	if size == 0 {
		return []byte{}, nil
	}
	if err := checkAddrRange(addr, size); err != nil {
		return nil, err
	}
	return saferio.ReadDataAt(&addrReaderAt{f.cr, addr}, size, 0)
}

// checkAddrRange checks that size bytes at addr do not wrap around to address 0.
func checkAddrRange(addr, size uint64) error {
	if size > 0 && addr > math.MaxUint64-(size-1) {
		return fmt.Errorf("%#x bytes at address %#x are past the largest address", size, addr)
	}
	return nil
}

// ReadAt reads data at offset within MachO
func (f *File) ReadAt(p []byte, off int64) (n int, err error) {
	return f.cr.ReadAt(p, off) // TODO: should this be f.cr  or f.sr?
}

func (f *File) ReadAtAddr(p []byte, addr uint64) (n int, err error) {
	return f.cr.ReadAtAddr(p, addr)
}

// GetOffset returns the file offset for a given virtual address
func (f *File) GetOffset(address uint64) (uint64, error) {
	return f.vma.GetOffset(address)
}

// addrResolvable reports whether vmaddr can be read from this file's reader.
//
// In-cache files resolve addresses against the entire shared cache, so
// cross-image references succeed. Standalone files (e.g. a dyld_shared_cache
// extracted dylib) only contain their own segments, so a cross-image reference
// is unresolvable and callers skip it rather than failing.
func (f *File) addrResolvable(vmaddr uint64) bool {
	if vmaddr == 0 || f.cr == nil {
		return false
	}
	if !f.hasFileData(vmaddr, 1) {
		return false
	}
	// Also probe the reader so physically truncated files are unresolvable.
	var buf [1]byte
	n, _ := f.cr.ReadAtAddr(buf[:], vmaddr)
	return n == len(buf)
}

// GetVMAddress returns the virtal address for a given file offset
func (f *File) GetVMAddress(offset uint64) (uint64, error) {
	return f.vma.GetVMAddress(offset)
}

func (f *File) getVMAddress(offset uint64) (uint64, error) {
	for _, seg := range f.Segments() {
		if !seg.isUnmapped() && offset >= seg.Offset && offset-seg.Offset < seg.Filesz {
			delta := offset - seg.Offset
			if seg.Addr > math.MaxUint64-delta {
				return 0, fmt.Errorf("address of offset %#x in segment %s overflows",
					offset, seg.Name)
			}
			return seg.Addr + delta, nil
		}
	}
	return 0, fmt.Errorf("offset %#x not within any mapped segment's file offset range", offset)
}

// GetBaseAddress returns the MachO's preferred load address
func (f *File) GetBaseAddress() uint64 {
	return f.preferredLoadAddress()
}

// GetPointer reads a 64-bit pointer at a file offset and applies the configured VM converter.
// The default converter returns decoded rebases as preferred VM addresses, not runtime offsets.
// The result is already converted; do not pass it to SlidePointer again. Use
// GetSlidPointerAtAddress when the pointer format must be selected from its source slot.
func (f *File) GetPointer(offset uint64) (uint64, error) {
	// Thread-safe: Use ReadAt which doesn't modify shared state
	buf := make([]byte, 8)
	if _, err := f.cr.ReadAt(buf, int64(offset)); err != nil {
		return 0, fmt.Errorf("failed to read pointer at offset %#x: %w", offset, err)
	}
	ptr := f.ByteOrder.Uint64(buf)
	// CRITICAL: Convert handles pointer sliding/rebasing for relocated pointers
	return f.vma.Convert(ptr), nil
}

// GetPointerAtAddress reads a 64-bit pointer at a VM address and applies the configured converter.
// The default converter returns decoded rebases as preferred VM addresses, not runtime offsets.
// The result is already converted; do not pass it to SlidePointer again. Use
// GetSlidPointerAtAddress when the pointer format must be selected from its source slot.
func (f *File) GetPointerAtAddress(address uint64) (uint64, error) {
	return f.readPointerAtAddress(address, 8)
}

func (f *File) readRawPointerAtAddress(address uint64, size int) (uint64, error) {
	var buf [8]byte
	n, err := f.cr.ReadAtAddr(buf[:size], address)
	if n == size { // an io.ReaderAt may return io.EOF with the last of its data
		err = nil
	} else if err == nil {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return 0, fmt.Errorf("failed to read pointer @ %#x: %w", address, err)
	}
	if size == 8 {
		return f.ByteOrder.Uint64(buf[:]), nil
	}
	return uint64(f.ByteOrder.Uint32(buf[:4])), nil
}

func (f *File) readPointerAtAddress(address uint64, size int) (uint64, error) {
	ptr, err := f.readRawPointerAtAddress(address, size)
	if err != nil {
		return 0, err
	}
	return f.vma.Convert(ptr), nil
}

// ResetFixupsCache clears the cached dyld fixups and export tries so subsequent
// lookups will reparse the load command payloads. A lookup that is already running
// finishes with the old ones.
func (f *File) ResetFixupsCache() {
	f.fixupsMu.Lock()
	defer f.fixupsMu.Unlock()
	f.fixups.Store(new(fixupState))
	f.exp = nil
	f.exportsByAddr.Store(nil)
	if f.vma != nil {
		f.vma.ChainedPointerFormat = 0
	}
}

func (f *File) fixupState() *fixupState {
	if state := f.fixups.Load(); state != nil {
		return state
	}
	f.fixups.CompareAndSwap(nil, new(fixupState))
	return f.fixups.Load()
}

// buildOnce returns the part of a fixupState that is in cell, building it there
// first if needed. It does not keep an error. build must not call buildOnce.
func buildOnce[T any](
	f *File, cell *atomic.Pointer[T], build func() (*T, error),
) (*T, error) {
	if part := cell.Load(); part != nil {
		return part, nil
	}
	f.fixupsMu.Lock()
	defer f.fixupsMu.Unlock()
	if part := cell.Load(); part != nil {
		return part, nil
	}
	part, err := build()
	if err != nil {
		return nil, err
	}
	cell.Store(part)
	return part, nil
}

// GetSlidPointerAtAddress reads a pointer from a source VM address. A configured pointer converter
// or explicitly rebased content takes precedence over image fixups. Otherwise the source slot
// selects its chained-pointer format, and decoded rebases are returned as preferred VM addresses.
// Do not convert the source address or result again.
func (f *File) GetSlidPointerAtAddress(address uint64) (uint64, error) {
	if f.customPointerConverter || f.vma.IsContentRebased {
		return f.readPointerAtAddress(address, int(f.pointerSize()))
	}
	state := f.fixupState()
	offset, offErr := f.vma.GetOffset(address)
	var rawBuf [8]byte
	var raw uint64
	var rawRead bool

	if offErr == nil && f.HasDyldChainedFixups() {
		dcf, err := f.chainedFixups(state)
		if err == nil && dcf != nil {
			if format, fmtErr := dcf.PointerFormatForOffset(offset); fmtErr == nil {
				size := fixupchains.PointerSize(format)
				if size == 4 || size == 8 {
					n, readErr := f.cr.ReadAt(rawBuf[:size], int64(offset))
					if readErr == nil && n == size {
						if size == 4 {
							raw = uint64(f.ByteOrder.Uint32(rawBuf[:4]))
						} else {
							raw = f.ByteOrder.Uint64(rawBuf[:8])
						}
						rawRead = true
						if target, rebErr := dcf.RebaseRaw(offset, raw, f.GetBaseAddress()); rebErr == nil {
							return target + f.preferredLoadAddress(), nil
						}
					}
				}
			}
		}
	}

	if !rawRead {
		var err error
		if raw, err = f.readRawPointerAtAddress(address, 8); err != nil {
			return 0, err
		}
	}

	if resolved, ok := f.decodeDyldInfoPointerAtAddress(state, address, raw); ok {
		return resolved, nil
	}

	return f.slidePointer(state, raw), nil
}

func (f *File) decodeChainedPointer(state *fixupState, value uint64) (uint64, bool) {
	if value == 0 || !f.HasDyldChainedFixups() {
		return 0, false
	}

	dcf, err := f.chainedFixups(state)
	if err != nil || dcf == nil {
		return 0, false
	}

	if target, ok := dcf.IsRebase(value, f.GetBaseAddress()); ok {
		return target + f.preferredLoadAddress(), true
	}

	bind, addend, ok := dcf.IsBind(value)
	if !ok {
		return 0, false
	}

	return f.resolveBindTarget(state, bind.LibOrdinal(), bind.Name, addend, value), true
}

func (f *File) cachedExportTrie(
	cell *atomic.Pointer[[]byte], read func() ([]byte, error),
) ([]byte, error) {
	data, err := buildOnce(f, cell, func() (*[]byte, error) {
		data, err := read()
		return &data, err
	})
	if err != nil {
		return nil, err
	}
	return *data, nil
}

func (f *File) loadDyldInfoExportsTrieData(
	state *fixupState, dinfo *DyldInfo,
) ([]byte, error) {
	return f.cachedExportTrie(&state.dyldInfoExports, func() ([]byte, error) {
		return f.readPayload(uint64(dinfo.ExportOff), uint64(dinfo.ExportSize))
	})
}

func (f *File) findTrieExport(data []byte, symbol string) (*trie.TrieExport, error) {
	r := bytes.NewReader(data)
	if _, err := trie.WalkTrie(r, symbol); err != nil {
		return nil, err
	}
	return trie.ReadExport(r, symbol, f.preferredLoadAddress())
}

func (f *File) readDyldInfoExport(
	state *fixupState, symbol string,
) (*trie.TrieExport, error) {
	dinfo := f.anyDyldInfo()
	if dinfo == nil || dinfo.ExportSize == 0 {
		return nil, ErrMachODyldInfoNotFound
	}
	data, err := f.loadDyldInfoExportsTrieData(state, dinfo)
	if err != nil {
		return nil, err
	}
	return f.findTrieExport(data, symbol)
}

// findLocalExport skips re-exports, which another image defines, and exports of an
// unknown kind, whose value has no known meaning.
func (f *File) findLocalExport(state *fixupState, symbol string) (*trie.TrieExport, bool) {
	for _, lookup := range []func(*fixupState, string) (*trie.TrieExport, error){
		f.readDyldExport, f.readDyldInfoExport,
	} {
		exp, err := lookup(state, symbol)
		if err == nil && !exp.Flags.ReExport() &&
			(exp.Flags.Regular() || exp.Flags.ThreadLocal() || exp.Flags.Absolute()) {
			return exp, true
		}
	}
	return nil, false
}

// findBindExport returns the address that dyld binds a pointer to symbol to, if the
// image exports it. Like dyld, it uses the symbol table only if there is no trie.
func (f *File) findBindExport(state *fixupState, symbol string) (uint64, bool) {
	if exp, ok := f.findLocalExport(state, symbol); ok {
		if exp.Flags.StubAndResolver() {
			return exp.Other, true // the stub, where Address is the resolver
		}
		return exp.Address, true
	}
	if f.hasExportsTrie() {
		return 0, false
	}
	for _, sym := range f.externalDefinitions() {
		if sym.Name == symbol && isExportedDefinition(sym.Type) {
			return sym.Value, true
		}
	}
	return 0, false
}

func isExportedDefinition(t types.NType) bool {
	return !t.IsDebugSym() && t.IsDefinedInSection() &&
		t.IsExternalSym() && !t.IsPrivateExternalSym()
}

func (f *File) hasExportsTrie() bool {
	if dxt := f.DyldExportsTrie(); dxt != nil && dxt.Size > 0 {
		return true
	}
	dinfo := f.anyDyldInfo()
	return dinfo != nil && dinfo.ExportSize > 0
}

// externalDefinitions returns the part of the symbol table that LC_DYSYMTAB gives
// for them, or the whole table without that command. It returns none if the part is
// outside the table.
func (f *File) externalDefinitions() []Symbol {
	if f.Symtab == nil {
		return nil
	}
	syms := f.Symtab.Syms
	if f.Dysymtab == nil {
		return syms
	}
	start := uint64(f.Dysymtab.Iextdefsym)
	end := start + uint64(f.Dysymtab.Nextdefsym)
	if end > uint64(len(syms)) {
		return nil
	}
	return syms[start:end]
}

// resolveLocalBindAddress also finds symbols that the image does not export.
func (f *File) resolveLocalBindAddress(
	state *fixupState, symbol string, addend int64,
) (uint64, bool) {
	if addr, ok := f.findBindExport(state, symbol); ok {
		return uint64(int64(addr) + addend), true
	}
	if f.Symtab == nil {
		return 0, false
	}
	for i := range f.Symtab.Syms {
		sym := &f.Symtab.Syms[i]
		if sym.Name == symbol && !sym.Type.IsDebugSym() &&
			(sym.Type.IsDefinedInSection() || sym.Type.IsAbsoluteSym()) {
			return uint64(int64(sym.Value) + addend), true
		}
	}
	return 0, false
}

func (f *File) resolveBindTarget(
	state *fixupState, ordinal int, name string, addend int64, raw uint64,
) uint64 {
	switch ordinal {
	case types.BIND_SPECIAL_DYLIB_SELF:
		if addr, ok := f.resolveLocalBindAddress(state, name, addend); ok {
			return addr
		}
		return 0
	case types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP: // dyld searches only exported symbols
		if addr, ok := f.findBindExport(state, name); ok {
			return uint64(int64(addr) + addend)
		}
		return raw
	default:
		return raw
	}
}

func (f *File) dyldInfoBindOrdinal(dylib string) int {
	switch dylib {
	case f.LibraryOrdinalName(types.BIND_SPECIAL_DYLIB_SELF):
		return types.BIND_SPECIAL_DYLIB_SELF
	case f.LibraryOrdinalName(types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP):
		return types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP
	default:
		return 1
	}
}

// rebaseTargets returns no targets if the rebase info cannot be parsed, which
// GetRebaseInfo reports. The binds stay usable then.
func (f *File) rebaseTargets(state *fixupState) *rebaseTargets {
	rebases, _ := f.rebaseInfo(state)
	targets, _ := buildOnce(f, &state.rebaseTargets, func() (*rebaseTargets, error) {
		targets := &rebaseTargets{
			bySlot: make(map[uint64]uint64), values: make(map[uint64]struct{}),
		}
		for _, rebase := range rebases {
			addr := rebase.Start + rebase.Offset
			targets.bySlot[addr] = f.normalizeDyldInfoPointer(rebase.Value)
			targets.values[rebase.Value] = struct{}{}
		}
		return targets, nil
	})
	return targets
}

// dyldInfoBind returns the first bind of the slot, or nil.
func (f *File) dyldInfoBind(state *fixupState, slotAddr uint64) (*types.Bind, error) {
	info, err := f.bindInfo(state)
	if err != nil {
		return nil, err
	}
	entries := entriesAt(&info.bySlot, info.binds, bindSlot, slotAddr)
	if len(entries) == 0 {
		return nil, nil
	}
	return &info.binds[entries[0].position], nil
}

func bindSlot(bind *types.Bind) uint64 { return bind.Start + bind.SegOffset }

func (f *File) normalizeDyldInfoPointer(value uint64) uint64 {
	if value == 0 {
		return 0
	}
	if f.FindSegmentForVMAddr(value) != nil {
		return value
	}

	base := f.GetBaseAddress()
	if value >= base {
		return value
	}

	candidate := value + base
	if f.FindSegmentForVMAddr(candidate) != nil {
		return candidate
	}

	return value
}

func (f *File) usesDyldInfoOnlyFixups() bool {
	return f.HasDyldInfoOnly() && !f.HasDyldChainedFixups()
}

func (f *File) decodeDyldInfoPointer(state *fixupState, value uint64) (uint64, bool) {
	if value == 0 || !f.usesDyldInfoOnlyFixups() {
		return 0, false
	}

	if _, ok := f.rebaseTargets(state).values[value]; !ok {
		return 0, false
	}
	return f.normalizeDyldInfoPointer(value), true
}

func (f *File) decodeDyldInfoPointerAtAddress(
	state *fixupState, address, raw uint64,
) (uint64, bool) {
	if !f.usesDyldInfoOnlyFixups() {
		return 0, false
	}

	if resolved, ok := f.rebaseTargets(state).bySlot[address]; ok {
		return resolved, true
	}

	if bind, err := f.dyldInfoBind(state, address); err == nil && bind != nil {
		ordinal := f.dyldInfoBindOrdinal(bind.Dylib)
		return f.resolveBindTarget(state, ordinal, bind.Name, bind.Addend, raw), true
	}

	return 0, false
}

func (f *File) resolveSlotPointer(state *fixupState, slotAddr, rawPtr uint64) uint64 {
	if !f.customPointerConverter && !f.vma.IsContentRebased {
		if resolved, ok := f.decodeDyldInfoPointerAtAddress(state, slotAddr, rawPtr); ok {
			return resolved
		}
	}
	return f.slidePointer(state, rawPtr)
}

func (f *File) bindInfoAt(
	state *fixupState, slotAddr, rawPtr uint64,
) (name string, ordinal int, addend int64, err error) {
	if f.HasDyldChainedFixups() {
		return f.chainedBindInfo(state, rawPtr)
	}
	if f.HasDyldInfoOnly() {
		return f.dyldInfoBindAt(state, slotAddr)
	}
	return "", 0, 0, ErrMachONoBindInfo
}

func (f *File) chainedBindInfo(
	state *fixupState, rawPtr uint64,
) (string, int, int64, error) {
	dcf, err := f.chainedFixups(state)
	if err != nil {
		return "", 0, 0, fmt.Errorf("failed to parse dyld chained fixups: %v", err)
	}
	if len(dcf.Imports) == 0 {
		return "", 0, 0, errNoImports
	}
	bind, addend, ok := dcf.IsBind(rawPtr)
	if !ok {
		return "", 0, 0, fmt.Errorf("pointer %#x %w", rawPtr, errNotBind)
	}
	return bind.Name, bind.LibOrdinal(), addend, nil
}

func (f *File) dyldInfoBindAt(
	state *fixupState, slotAddr uint64,
) (string, int, int64, error) {
	bind, err := f.dyldInfoBind(state, slotAddr)
	if err != nil {
		return "", 0, 0, fmt.Errorf("failed to parse LC_DYLD_INFO_ONLY bind info: %v", err)
	}
	if bind == nil {
		return "", 0, 0, fmt.Errorf("pointer %#x %w", slotAddr, errNotBind)
	}
	return bind.Name, f.dyldInfoBindOrdinal(bind.Dylib), bind.Addend, nil
}

func (f *File) bindNameAt(state *fixupState, slotAddr, rawPtr uint64) (string, error) {
	name, _, _, err := f.bindInfoAt(state, slotAddr, rawPtr)
	return name, err
}

// SlidePointer converts stored pointer bits to a VM address using the configured converter or
// the image's fixups. Decoded chained rebases use the preferred load address.
// Do not pass a source-slot address or an already converted result.
// Use GetSlidPointerAtAddress when the source slot is available, especially for mixed formats.
func (f *File) SlidePointer(ptr uint64) uint64 {
	return f.slidePointer(f.fixupState(), ptr)
}

func (f *File) slidePointer(state *fixupState, ptr uint64) uint64 {
	if f.customPointerConverter || f.vma.IsContentRebased {
		return f.vma.Convert(ptr)
	}
	return f.decodePointer(state, ptr)
}

// convertToVMAddr is the default converter.
func (f *File) convertToVMAddr(value uint64) uint64 {
	return f.decodePointer(f.fixupState(), value)
}

func (f *File) decodePointer(state *fixupState, value uint64) uint64 {
	if value == 0 {
		return 0
	}
	if f.vma.IsContentRebased {
		return value - uint64(f.vma.Slide)
	}
	if resolved, ok := f.decodeChainedPointer(state, value); ok {
		return resolved
	}
	if resolved, ok := f.decodeDyldInfoPointer(state, value); ok {
		return resolved
	} else if f.isArm64e() {
		// TODO: fix this dumb hack for SUPPORT_OLD_ARM64E_FORMAT
		dcf := fixupchains.DyldChainedFixups{
			PointerFormat: fixupchains.DYLD_CHAINED_PTR_ARM64E,
		}
		if target, ok := dcf.IsRebase(value, f.GetBaseAddress()); ok {
			return target + f.preferredLoadAddress()
		} else if bind, addend, ok := dcf.IsBind(value); ok {
			return f.resolveBindTarget(state, bind.LibOrdinal(), bind.Name, addend, value)
		}
	}
	return value
}

// GetBindName returns the import name for a given dyld chained pointer
func (f *File) GetBindName(pointer uint64) (string, error) {
	return f.bindName(f.fixupState(), pointer)
}

func (f *File) bindName(state *fixupState, pointer uint64) (string, error) {
	info := state.binds.Load()
	if info == nil || !info.exposed.Load() || !f.usesDyldInfoOnlyFixups() {
		return f.bindNameAt(state, pointer, pointer)
	}
	// The index can miss a bind that the caller of GetBindInfo moved.
	for i := range info.binds {
		if bindSlot(&info.binds[i]) == pointer {
			return info.binds[i].Name, nil
		}
	}
	return "", fmt.Errorf("pointer %#x %w", pointer, errNotBind)
}

// GetCString returns a c-string at a given virtual address in the MachO
func (f *File) GetCString(addr uint64) (string, error) {
	const maxLength = 1 << 20 // 1 MiB safety cap
	limit := f.fileDataSize(addr, maxLength)

	bp := cstringBufPool.Get().(*[]byte)
	buf := *bp
	defer cstringBufPool.Put(bp)

	var out []byte
	current := addr

	for uint64(len(out)) < limit {
		readBuf := buf
		if remaining := limit - uint64(len(out)); uint64(len(readBuf)) > remaining {
			readBuf = readBuf[:remaining]
		}
		n, err := f.cr.ReadAtAddr(readBuf, current)
		if n > 0 {
			nullIdx := bytes.IndexByte(buf[:n], 0)
			if nullIdx >= 0 {
				if len(out) == 0 {
					return string(buf[:nullIdx]), nil
				}
				out = append(out, buf[:nullIdx]...)
				return string(out), nil
			}
			out = append(out, buf[:n]...)
			current += uint64(n)
			if errors.Is(err, io.EOF) {
				return "", fmt.Errorf("%w at address %#x", ErrCStringNoTerminator, addr)
			}
			continue
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(out) == 0 {
					return "", fmt.Errorf("%w at address %#x", ErrCStringNotFound, addr)
				}
				return "", fmt.Errorf("%w at address %#x", ErrCStringNoTerminator, addr)
			}
			return "", fmt.Errorf("failed to read at address %#x: %w", current, err)
		}

		// No bytes read and no error, avoid infinite loop
		break
	}

	if len(out) == 0 {
		return "", fmt.Errorf("%w at address %#x", ErrCStringNotFound, addr)
	}
	return "", fmt.Errorf("%w at address %#x", ErrCStringNoTerminator, addr)
}

// getUTF16String reads a UTF-16LE encoded string at a given virtual address.
// charCount is the number of UTF-16 code units (not bytes).
func (f *File) getUTF16String(addr, charCount uint64) (string, error) {
	if charCount == 0 {
		return "", nil
	}
	const maxCharCount = 1 << 20 // 1M code units safety cap
	if charCount > maxCharCount {
		return "", fmt.Errorf("implausible UTF-16 char count %d at address %#x", charCount, addr)
	}
	buf := make([]byte, charCount*2)
	if _, err := f.cr.ReadAtAddr(buf, addr); err != nil {
		return "", fmt.Errorf("failed to read UTF-16 string at address %#x: %w", addr, err)
	}
	var out strings.Builder
	// A code unit needs at most three UTF-8 bytes; a surrogate pair needs four.
	out.Grow(int(charCount) * 3)
	for i := 0; i < len(buf); i += 2 {
		code := f.ByteOrder.Uint16(buf[i:])
		r := rune(code)
		switch {
		case code >= 0xd800 && code <= 0xdbff:
			if i+2 < len(buf) {
				next := f.ByteOrder.Uint16(buf[i+2:])
				if next >= 0xdc00 && next <= 0xdfff {
					r = utf16.DecodeRune(r, rune(next))
					i += 2
					break
				}
			}
			r = unicode.ReplacementChar
		case code >= 0xdc00 && code <= 0xdfff:
			r = unicode.ReplacementChar
		}
		out.WriteRune(r)
	}
	return out.String(), nil
}

func (f *File) GetCStrings() (map[string]map[string]uint64, error) {
	strs := make(map[string]map[string]uint64)

	for _, sec := range f.Sections {
		if !sec.Flags.IsCstringLiterals() && sec.Name != "__os_log" {
			continue
		}
		// Thread-safe: Use ReadAtAddr which doesn't modify shared state
		dat, err := f.readAddrRange(sec.Addr, sec.Size)
		if err != nil {
			return nil, fmt.Errorf("failed to read cstring data in %s.%s: %w",
				sec.Seg, sec.Name, err)
		}
		strs[fmt.Sprintf("%s.%s", sec.Seg, sec.Name)] = printableCStrings(string(dat), sec.Addr)
	}

	return strs, nil
}

// printableCStrings returns the address of each terminated string in text,
// which is at addr, that has only printable characters.
func printableCStrings(text string, addr uint64) map[string]uint64 {
	strs := make(map[string]uint64)
	for {
		s, rest, ok := strings.Cut(text, "\x00")
		if !ok {
			return strs
		}
		// Check if string contains printable characters (including Unicode like emojis)
		if len(s) > 0 && strings.IndexFunc(s, isUnprintable) < 0 {
			strs[s] = addr
		}
		addr += uint64(len(s)) + 1
		text = rest
	}
}

func isUnprintable(r rune) bool {
	return !unicode.IsPrint(r) && !unicode.IsSpace(r)
}

// GetCStringAtOffset returns a c-string at a given offset into the MachO
func (f *File) GetCStringAtOffset(strOffset int64) (string, error) {
	const maxLength = 1 << 20 // 1 MiB safety cap

	bp := cstringBufPool.Get().(*[]byte)
	buf := *bp
	defer cstringBufPool.Put(bp)
	var out []byte
	current := strOffset

	for len(out) < maxLength {
		n, err := f.cr.ReadAt(buf, current)
		if n > 0 {
			nullIdx := bytes.IndexByte(buf[:n], 0)
			if nullIdx >= 0 {
				if len(out) == 0 {
					return string(buf[:nullIdx]), nil
				}
				out = append(out, buf[:nullIdx]...)
				return string(out), nil
			}
			out = append(out, buf[:n]...)
			current += int64(n)
			if errors.Is(err, io.EOF) {
				return "", fmt.Errorf("%w at offset %#x", ErrCStringNoTerminator, strOffset)
			}
			continue
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(out) == 0 {
					return "", fmt.Errorf("%w at offset %#x", ErrCStringNotFound, strOffset)
				}
				return "", fmt.Errorf("%w at offset %#x", ErrCStringNoTerminator, strOffset)
			}
			return "", fmt.Errorf("failed to read at offset %#x: %w", current, err)
		}

		break
	}

	if len(out) == 0 {
		return "", fmt.Errorf("%w at offset %#x", ErrCStringNotFound, strOffset)
	}
	return "", fmt.Errorf("%w at offset %#x", ErrCStringNoTerminator, strOffset)
}

// IsCString returns cstring at given virtual address if is in a CstringLiterals section
func (f *File) IsCString(addr uint64) (string, bool) {
	for _, sec := range f.Sections {
		if sec.Flags.IsCstringLiterals() {
			if addr >= sec.Addr && addr-sec.Addr < sec.Size {
				str, err := f.GetCString(addr)
				if err != nil {
					return "", false
				}
				return str, true
			}
		}
	}
	return "", false
}

func (f *File) GetLoadsByName(name string) []Load {
	var loads []Load
	for _, l := range f.Loads {
		if l.Command().Command().String() == name {
			loads = append(loads, l)
		}
	}
	return loads
}

// Segment returns the first Segment with the given name, or nil if no such segment exists.
func (f *File) Segment(name string) *Segment {
	for _, l := range f.Loads {
		if s, ok := l.(*Segment); ok && s.Name == name {
			return s
		}
	}
	return nil
}

// Segments returns all Segments.
func (f *File) Segments() Segments {
	var segs Segments
	for _, l := range f.Loads {
		if s, ok := l.(*Segment); ok {
			segs = append(segs, s)
		}
	}
	// sort.Sort(segs)
	return segs
}

// GetSectionsForSegment returns all the segment's sections or nil if it doesn't have any
func (f *File) GetSectionsForSegment(name string) []*types.Section {
	var secs []*types.Section
	if seg := f.Segment(name); seg != nil {
		if seg.Nsect > 0 {
			for i := uint32(0); i < seg.Nsect; i++ {
				if int(i+seg.Firstsect) < len(f.Sections) {
					secs = append(secs, f.Sections[i+seg.Firstsect])
				}
			}
			return secs
		}
	}
	return nil
}

// Section returns the section with the given name in the given segment,
// or nil if no such section exists.
//
// The segment is the one that the section's own header names. If the file has
// no segment of that name, or if the name belongs to another section already, it
// is the segment that contains the section.
func (f *File) Section(segment, section string) *types.Section {
	if sec := f.sectionByHeader(segment, section); sec != nil {
		return sec
	}
	return f.foreignSection(segment, section)
}

// sectionByHeader returns the section whose own header has the given names. If
// there are several, the one that the segment contains goes first.
func (f *File) sectionByHeader(segment, section string) *types.Section {
	named := func(sec *types.Section) bool { return sec.Seg == segment && sec.Name == section }
	first := slices.IndexFunc(f.Sections, named)
	if first < 0 {
		return nil
	}
	if seg := f.Segment(segment); seg != nil {
		contained := f.sectionsIn(seg)
		if i := slices.IndexFunc(contained, named); i >= 0 {
			return contained[i]
		}
	}
	return f.Sections[first]
}

// foreignSection returns a section by the name of the segment that contains it,
// if the segment that the section's own header names does not lead to it.
func (f *File) foreignSection(segment, section string) *types.Section {
	seg := f.Segment(segment)
	if seg == nil || segment == "" { // An object file has one unnamed segment.
		return nil
	}
	for _, sec := range f.sectionsIn(seg) {
		if sec.Name != section {
			continue
		}
		if f.Segment(sec.Seg) == nil || f.sectionByHeader(sec.Seg, section) != sec {
			return sec
		}
	}
	return nil
}

// FindSegmentForVMAddr returns the segment containing a given virtual memory ddress.
func (f *File) FindSegmentForVMAddr(vmAddr uint64) *Segment {
	if f.FileTOC.FileHeader.Type == types.MH_FILESET {
		for _, fs := range f.FileSets() {
			if mfe, err := f.GetFileSetFileByName(fs.EntryID); err == nil {
				if seg := mfe.FindSegmentForVMAddr(vmAddr); seg != nil {
					seg.Name = fmt.Sprintf("%s.%s", fs.EntryID, seg.Name)
					return seg
				}
			}
		}
	}
	return f.segmentForFileAddress(vmAddr)
}

// FindSectionForVMAddr returns the section containing a given virtual memory ddress.
func (f *File) FindSectionForVMAddr(vmAddr uint64) *types.Section {
	if f.FileTOC.FileHeader.Type == types.MH_FILESET {
		for _, fs := range f.FileSets() {
			if mfe, err := f.GetFileSetFileByName(fs.EntryID); err == nil {
				if sec := mfe.FindSectionForVMAddr(vmAddr); sec != nil {
					sec.Name = fmt.Sprintf("%s.%s", fs.EntryID, sec.Name)
					return sec
				}
			}
		}
	}
	return f.sectionForFileAddress(vmAddr)
}

// UUID returns the UUID load command, or nil if no UUID exists.
func (f *File) UUID() *UUID {
	for _, l := range f.Loads {
		if u, ok := l.(*UUID); ok {
			return u
		}
	}
	return nil
}

// DylibID returns the dylib ID load command, or nil if no dylib ID exists.
func (f *File) DylibID() *IDDylib {
	for _, l := range f.Loads {
		if s, ok := l.(*IDDylib); ok {
			return s
		}
	}
	return nil
}

// DyldInfo returns the dyld info load command, or nil if no dyld info exists.
func (f *File) DyldInfo() *DyldInfo {
	for _, l := range f.Loads {
		if s, ok := l.(*DyldInfo); ok {
			return s
		}
	}
	return nil
}

// DyldInfoOnly returns the dyld info only load command, or nil if no dyld info only exists.
func (f *File) DyldInfoOnly() *DyldInfoOnly {
	for _, l := range f.Loads {
		if s, ok := l.(*DyldInfoOnly); ok {
			return s
		}
	}
	return nil
}

// SourceVersion returns the source version load command, or nil if no source version exists.
func (f *File) SourceVersion() *SourceVersion {
	for _, l := range f.Loads {
		if s, ok := l.(*SourceVersion); ok {
			return s
		}
	}
	return nil
}

// BuildVersions returns the build version load commands as an array.
func (f *File) BuildVersions() []*BuildVersion {
	var builds []*BuildVersion
	for _, l := range f.Loads {
		if s, ok := l.(*BuildVersion); ok {
			builds = append(builds, s)
		}
	}
	return builds
}

// VersionMin returns the minimum-version load command, or nil if no minimum-version exists.
func (f *File) VersionMin() *VersionMin {
	for _, l := range f.Loads {
		switch s := l.(type) {
		case *VersionMinMacOSX:
			return &s.VersionMin
		case *VersionMinTvOS:
			return &s.VersionMin
		case *VersionMinWatchOS:
			return &s.VersionMin
		case *VersionMiniPhoneOS:
			return &s.VersionMin
		}
	}
	return nil
}

// FileSets returns an array of Fileset entries.
func (f *File) FileSets() []*FilesetEntry {
	var fsets []*FilesetEntry
	for _, l := range f.Loads {
		if fs, ok := l.(*FilesetEntry); ok {
			fsets = append(fsets, fs)
		}
	}
	return fsets
}

// GetFileSetFileByName returns the Fileset MachO for a given name: the entry
// with that ID or, if there is none, the first whose ID ends with name.
func (f *File) GetFileSetFileByName(name string) (*File, error) {
	fs := f.findFilesetEntry(name)
	if fs == nil {
		return nil, fmt.Errorf("fileset does NOT contain %s", name)
	}
	return NewFile(io.NewSectionReader(f.sr, int64(fs.FileOffset), 1<<63-1), FileConfig{
		Offset:        int64(fs.FileOffset),
		SectionReader: f.sr,
		CacheReader:   f.cr,
		VMAddrConverter: types.VMAddrConverter{
			Converter:    f.convertToVMAddr,
			VMAddr2Offet: f.GetOffset,
			Offet2VMAddr: f.GetVMAddress,
		},
	})
}

// findFilesetEntry prefers an exact ID, then one that differs only in case,
// then a case-insensitive suffix match. It returns nil if nothing matches.
func (f *File) findFilesetEntry(name string) *FilesetEntry {
	var folded, suffixed *FilesetEntry
	suffix := strings.ToLower(name)
	for _, fs := range f.FileSets() {
		switch {
		case fs.EntryID == name:
			return fs
		case folded == nil && strings.EqualFold(fs.EntryID, name):
			folded = fs
		case suffixed == nil && strings.HasSuffix(strings.ToLower(fs.EntryID), suffix):
			suffixed = fs
		}
	}
	if folded != nil {
		return folded
	}
	return suffixed
}

// DataInCode returns the LC_DATA_IN_CODE, or nil if none exists.
func (f *File) DataInCode() *DataInCode {
	for _, l := range f.Loads {
		if s, ok := l.(*DataInCode); ok {
			return s
		}
	}
	return nil
}

// FunctionStarts returns the function starts array, or nil if none exists.
func (f *File) FunctionStarts() *FunctionStarts {
	for _, l := range f.Loads {
		if s, ok := l.(*FunctionStarts); ok {
			return s
		}
	}
	return nil
}

// FunctionVariants returns the LC_FUNCTION_VARIANTS load command, or nil if none exists.
func (f *File) FunctionVariants() *FunctionVariants {
	for _, l := range f.Loads {
		if fv, ok := l.(*FunctionVariants); ok {
			return fv
		}
	}
	return nil
}

// FunctionVariantFixups returns the LC_FUNCTION_VARIANT_FIXUPS load command, or nil if none exists.
func (f *File) FunctionVariantFixups() *FunctionVariantFixups {
	for _, l := range f.Loads {
		if fv, ok := l.(*FunctionVariantFixups); ok {
			return fv
		}
	}
	return nil
}

// GetFunctionVariants parses and returns the function variants data.
func (f *File) GetFunctionVariants() (*types.FuncVarData, error) {
	fv := f.FunctionVariants()
	if fv == nil {
		return nil, fmt.Errorf("LC_FUNCTION_VARIANTS not found")
	}

	// Return cached data if already parsed
	if fv.Data != nil {
		f.resolveFunctionVariantSymbolsIfParsed(fv)
		return fv.Data, nil
	}

	// Read the payload data
	data, err := f.readPayload(uint64(fv.Offset), uint64(fv.Size))
	if err != nil {
		return nil, fmt.Errorf("failed to read function variants data: %v", err)
	}

	// Parse the data
	parsed, err := ParseFunctionVariants(data, f.ByteOrder)
	if err != nil {
		return nil, err
	}

	// Cache the parsed data
	fv.Data = parsed

	f.resolveFunctionVariantSymbolsIfParsed(fv)

	return parsed, nil
}

// GetFunctionVariantFixups parses and returns the function variant fixups data.
func (f *File) GetFunctionVariantFixups() (*types.FuncVarFixupsData, error) {
	fv := f.FunctionVariantFixups()
	if fv == nil {
		return nil, fmt.Errorf("LC_FUNCTION_VARIANT_FIXUPS not found")
	}

	// Return cached data if already parsed
	if fv.Data != nil {
		return fv.Data, nil
	}

	// Read the payload data
	data, err := f.readPayload(uint64(fv.Offset), uint64(fv.Size))
	if err != nil {
		return nil, fmt.Errorf("failed to read function variant fixups data: %v", err)
	}

	// Parse the data
	parsed, err := ParseFunctionVariantFixups(data, f.ByteOrder)
	if err != nil {
		return nil, err
	}

	// Cache the parsed data
	fv.Data = parsed

	return parsed, nil
}

// LazyLoadDylibInfos returns all LC_LAZY_LOAD_DYLIB_INFO load commands.
// A single binary may carry many of these, so this returns a slice (nil if none).
func (f *File) LazyLoadDylibInfos() []*LazyLoadDylibInfo {
	var lazies []*LazyLoadDylibInfo
	for _, l := range f.Loads {
		if ll, ok := l.(*LazyLoadDylibInfo); ok {
			lazies = append(lazies, ll)
		}
	}
	return lazies
}

// GetLazyLoadedDylibs decodes the payloads of all LC_LAZY_LOAD_DYLIB_INFO load
// commands, caching the result on each command's Data field. It returns the
// successfully decoded payloads in load-command order; a malformed payload is
// skipped and its error joined into the returned error so valid siblings still
// decode. It returns (nil, nil) when the binary has no such commands.
func (f *File) GetLazyLoadedDylibs() ([]*LazyLoadedDylib, error) {
	infos := f.LazyLoadDylibInfos()
	if len(infos) == 0 {
		return nil, nil
	}

	dylibs := make([]*LazyLoadedDylib, 0, len(infos))
	var errs []error
	for _, ll := range infos {
		// Return cached data if already parsed
		if ll.Data != nil {
			dylibs = append(dylibs, ll.Data)
			continue
		}

		// Read the payload data
		data, err := saferio.ReadDataAt(f.cr, uint64(ll.Size), int64(ll.Offset))
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to read lazy load dylib info data at offset %#x: %v", ll.Offset, err))
			continue
		}

		// Parse the data
		parsed, err := ParseLazyLoadDylibInfo(data, f.ByteOrder)
		if err != nil {
			errs = append(errs, err)
			continue
		}

		// Walk the fixup chain to map each bound slot to its symbol. This is
		// best-effort: the path/symbols stay valid even if the chain walk fails.
		if err := f.walkLazyLoadChain(parsed); err != nil {
			errs = append(errs, err)
		}

		// Cache the parsed data
		ll.Data = parsed
		dylibs = append(dylibs, parsed)
	}

	if len(errs) > 0 {
		return dylibs, errors.Join(errs...)
	}
	return dylibs, nil
}

// walkLazyLoadChain follows the chained-pointer fixup chain at
// lld.ChainStartImageOffset, appending each bound slot to lld.Fixups and
// resolving its ordinal to lld.Symbols. The chain lives in the image (not the
// __LINKEDIT blob) and is encoded per lld.PointerFormat.
func (f *File) walkLazyLoadChain(lld *LazyLoadedDylib) error {
	if lld.ChainStartImageOffset == 0 {
		return nil
	}
	step, ok := fixupchains.Stride(lld.PointerFormat)
	if !ok {
		return fmt.Errorf("lazy load dylib %q: unsupported pointer format %s", lld.LoadPath, lld.PointerFormat)
	}

	base := f.GetBaseAddress()
	imgOff := uint64(lld.ChainStartImageOffset)
	buf := make([]byte, 8)
	const maxChain = 1 << 20 // guard against a malformed/cyclic chain
	for i := 0; i < maxChain; i++ {
		vmaddr := base + imgOff
		fileOff, err := f.GetOffset(vmaddr)
		if err != nil {
			return fmt.Errorf("lazy load dylib %q: map chain offset %#x: %v", lld.LoadPath, imgOff, err)
		}
		if _, err := f.cr.ReadAt(buf, int64(fileOff)); err != nil {
			return fmt.Errorf("lazy load dylib %q: read chain at %#x: %v", lld.LoadPath, fileOff, err)
		}
		raw := f.ByteOrder.Uint64(buf)

		fixup, next, err := decodeLazyLoadFixup(lld.PointerFormat, raw, vmaddr, fileOff, lld.Symbols)
		if err != nil {
			return fmt.Errorf("lazy load dylib %q: %v", lld.LoadPath, err)
		}
		if fixup != nil {
			lld.Fixups = append(lld.Fixups, *fixup)
		}
		if next == 0 {
			return nil
		}
		imgOff += next * step
	}
	return fmt.Errorf("lazy load dylib %q: fixup chain exceeded %d entries (malformed?)", lld.LoadPath, maxChain)
}

// decodeLazyLoadFixup decodes a single chained-pointer slot. It returns the
// decoded bind (nil for a rebase slot, which carries no symbol), the chain's
// raw next delta, and an error for unsupported formats.
func decodeLazyLoadFixup(format fixupchains.DCPtrKind, raw, vmaddr, fileOff uint64, symbols []string) (*LazyLoadFixup, uint64, error) {
	resolve := func(ordinal uint64) string {
		if ordinal < uint64(len(symbols)) {
			return symbols[ordinal]
		}
		return ""
	}

	switch format {
	case fixupchains.DYLD_CHAINED_PTR_ARM64E,
		fixupchains.DYLD_CHAINED_PTR_ARM64E_USERLAND,
		fixupchains.DYLD_CHAINED_PTR_ARM64E_KERNEL,
		fixupchains.DYLD_CHAINED_PTR_ARM64E_FIRMWARE,
		fixupchains.DYLD_CHAINED_PTR_ARM64E_USERLAND24:
		next := fixupchains.DcpArm64eNext(raw)
		if !fixupchains.DcpArm64eIsBind(raw) {
			return nil, next, nil // rebase slot, not a symbol bind
		}
		is24 := format == fixupchains.DYLD_CHAINED_PTR_ARM64E_USERLAND24
		fixup := &LazyLoadFixup{Address: vmaddr, Offset: fileOff}
		switch {
		case fixupchains.DcpArm64eIsAuth(raw) && is24:
			b := fixupchains.DyldChainedPtrArm64eAuthBind24{Pointer: raw}
			fixup.Ordinal = uint32(b.Ordinal())
			fixup.Auth, fixup.Key, fixup.AddrDiv, fixup.Diversity = true, uint8(b.Key()), b.AddrDiv() != 0, uint16(b.Diversity())
		case fixupchains.DcpArm64eIsAuth(raw):
			b := fixupchains.DyldChainedPtrArm64eAuthBind{Pointer: raw}
			fixup.Ordinal = uint32(b.Ordinal())
			fixup.Auth, fixup.Key, fixup.AddrDiv, fixup.Diversity = true, uint8(b.Key()), b.AddrDiv() != 0, uint16(b.Diversity())
		case is24:
			fixup.Ordinal = uint32(fixupchains.DyldChainedPtrArm64eBind24{Pointer: raw}.Ordinal())
		default:
			fixup.Ordinal = uint32(fixupchains.DyldChainedPtrArm64eBind{Pointer: raw}.Ordinal())
		}
		fixup.Symbol = resolve(uint64(fixup.Ordinal))
		return fixup, next, nil
	case fixupchains.DYLD_CHAINED_PTR_64,
		fixupchains.DYLD_CHAINED_PTR_64_OFFSET:
		next := fixupchains.Generic64Next(raw)
		if !fixupchains.Generic64IsBind(raw) {
			return nil, next, nil
		}
		b := fixupchains.DyldChainedPtr64Bind{Pointer: raw}
		return &LazyLoadFixup{Address: vmaddr, Offset: fileOff, Ordinal: uint32(b.Ordinal()), Symbol: resolve(b.Ordinal())}, next, nil
	default:
		return nil, 0, fmt.Errorf("unsupported pointer format %s for lazy load fixup chain", format)
	}
}

// Enrich pre-parses optional data to add detail to load command stringers/JSON.
// It is best-effort; any encountered errors are returned as a joined error.
func (f *File) Enrich() error {
	var errs []error

	if f.DyldExportsTrie() != nil {
		if _, err := f.loadExports(); err != nil {
			errs = append(errs, err)
		}
	}

	if f.FunctionVariants() != nil {
		if _, err := f.GetFunctionVariants(); err != nil {
			errs = append(errs, err)
		}
	}

	if f.FunctionVariantFixups() != nil {
		if _, err := f.GetFunctionVariantFixups(); err != nil {
			errs = append(errs, err)
		}
	}

	if _, err := f.GetLazyLoadedDylibs(); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

func (f *File) resolveFunctionVariantSymbolsIfParsed(fv *FunctionVariants) {
	if fv == nil || fv.Data == nil || len(fv.Data.Tables) == 0 {
		return
	}
	exports := f.parsedExports()
	if f.Symtab == nil && exports == nil {
		return
	}

	addrToName := make(map[uint64]string)
	if f.Symtab != nil {
		addrToName = make(map[uint64]string, len(f.Symtab.Syms))
		for _, sym := range f.Symtab.Syms {
			if _, ok := addrToName[sym.Value]; !ok {
				addrToName[sym.Value] = sym.Name
			}
		}
	}
	for _, exp := range exports {
		if _, ok := addrToName[exp.Address]; !ok {
			addrToName[exp.Address] = exp.Name
		}
	}

	if len(addrToName) == 0 {
		return
	}
	for i := range fv.Data.Tables {
		for j := range fv.Data.Tables[i].Entries {
			entry := &fv.Data.Tables[i].Entries[j]
			if entry.IsTableIndex() || entry.Symbol != "" {
				continue
			}
			if name, ok := addrToName[uint64(entry.ImplValue())]; ok {
				entry.Symbol = name
			}
		}
	}
}

// GenerateFunctionStarts returns the functions that start with a pacibsp
// instruction, or the function array if that was already read.
func (f *File) GenerateFunctionStarts() ([]types.Function, error) {
	funcs, err := f.generateFunctions()
	f.exposeFunctions()
	return funcs, err
}

// generateFunctions is GenerateFunctionStarts for callers that keep the
// functions private and unchanged.
func (f *File) generateFunctions() ([]types.Function, error) {
	if len(f.functions) > 0 {
		return f.functions, nil
	}

	if !f.isArm64e() {
		return nil, ErrMachOArchNotSupported
	}

	text := f.Section("__TEXT", "__text")
	if text == nil {
		text = f.Section("__TEXT_EXEC", "__text")
		if text == nil {
			return nil, ErrMachOSectionNotFound
		}
	}
	funcs, err := f.functionsAtPrologues(text)
	if err != nil {
		return nil, err
	}

	f.setFunctions(funcs)

	return funcs, nil
}

// functionsAtPrologues returns the functions of text, each of which ends where
// the next one starts.
func (f *File) functionsAtPrologues(text *types.Section) ([]types.Function, error) {
	data, err := text.Data()
	if err != nil {
		return nil, fmt.Errorf("failed to read __text section data: %v", err)
	}

	instructions := make([]uint32, len(data)/binary.Size(uint32(0)))
	if err := binary.Read(bytes.NewReader(data), f.ByteOrder, &instructions); err != nil {
		return nil, fmt.Errorf("failed to read __text section data: %v", err)
	}

	var funcs []types.Function
	for idx, instr := range instructions {
		if instr == 0xd503237f { // pacibsp
			funcs = append(funcs, types.Function{
				StartAddr: text.Addr + uint64(idx*4),
			})
		}
	}
	if len(funcs) == 0 {
		return nil, fmt.Errorf(
			"failed to find any function starts by searching for 'pacibsp' prologues")
	}
	// set end addresses
	for i := 0; i < len(funcs)-1; i++ {
		funcs[i].EndAddr = funcs[i+1].StartAddr
	}
	funcs[len(funcs)-1].EndAddr = Align(text.Addr+text.Size, uint64(text.Align))
	return funcs, nil
}

// GetFunctions returns the function array, or nil if none exists.
func (f *File) GetFunctions(data ...byte) []types.Function {
	funcs := f.loadFunctions(data...)
	f.exposeFunctions()
	return funcs
}

// loadFunctions is GetFunctions for callers that keep the functions private and
// unchanged.
func (f *File) loadFunctions(data ...byte) []types.Function {
	if len(f.functions) > 0 {
		return f.functions
	}

	fs := f.FunctionStarts()
	if fs == nil {
		funcs, err := f.generateFunctions()
		if err != nil {
			return nil
		}
		return funcs
	}

	if len(data) == 0 {
		var err error
		data, err = f.readPayload(uint64(fs.Offset), uint64(fs.Size))
		if err != nil {
			return nil
		}
	}

	// Without functions there is nothing to cache, and each later lookup would
	// repeat the write.
	funcs := f.parseFunctionStarts(data)
	if len(funcs) > 0 {
		f.setFunctions(funcs)
	}
	return funcs
}

// parseFunctionStarts returns the functions of LC_FUNCTION_STARTS data, or nil
// if it has no first address.
func (f *File) parseFunctionStarts(data []byte) []types.Function {
	r := bytes.NewReader(data)
	offset, err := trie.ReadUleb128(r)
	if err != nil {
		return nil
	}

	var funcs []types.Function
	startVMA := offset + f.GetBaseAddress()
	for {
		// A zero delta or the end of the data ends the list.
		offset, err = trie.ReadUleb128(r)
		if err != nil || offset == 0 {
			break
		}
		funcs = append(funcs, types.Function{
			StartAddr: startVMA,
			EndAddr:   startVMA + offset,
		})
		startVMA += offset
	}

	// get last function
	if s := f.FindSectionForVMAddr(startVMA); s != nil {
		funcs = append(funcs, types.Function{
			StartAddr: startVMA,
			EndAddr:   s.Addr + s.Size,
		})
	}
	return funcs
}

// GetFunctionForVMAddr returns the function containing a given virual address
func (f *File) GetFunctionForVMAddr(addr uint64) (types.Function, error) {
	for _, fn := range f.functionsNear(addr) {
		if addr >= fn.StartAddr && addr < fn.EndAddr {
			return fn, nil
		}
	}
	return types.Function{}, fmt.Errorf("address %#016x not in any function", addr)
}

// functionsNear returns the functions that can contain addr.
func (f *File) functionsNear(addr uint64) []types.Function {
	funcs := f.loadFunctions()
	if f.functionsExposed == nil || f.functionsExposed.Load() {
		return funcs
	}
	index := f.functionIndex.Load()
	if index == nil || !sameSlice(index.items, funcs) {
		index = newFunctionIndex(funcs)
		f.functionIndex.Store(index)
	}
	return index.candidates(addr)
}

// GetFunctionsForRange returns the functions contained in a given virual address range
func (f *File) GetFunctionsForRange(start, end uint64) ([]types.Function, error) {
	var funcs []types.Function
	for _, fn := range f.loadFunctions() {
		if start >= fn.StartAddr && fn.StartAddr < end {
			funcs = append(funcs, fn)
		}
	}
	return funcs, nil
}

func (f *File) GetFunctionData(fn types.Function) ([]byte, error) {
	if fn.EndAddr <= fn.StartAddr {
		return nil, fmt.Errorf("invalid function range %#x - %#x", fn.StartAddr, fn.EndAddr)
	}
	size := fn.EndAddr - fn.StartAddr
	data, err := f.readAddrRange(fn.StartAddr, size)
	if err != nil {
		return nil, fmt.Errorf("failed to read %#x bytes of data at address %#x: %v",
			size, fn.StartAddr, err)
	}
	return data, nil
}

// CodeSignature returns the code signature, or nil if none exists.
func (f *File) CodeSignature() *CodeSignature {
	for _, l := range f.Loads {
		if s, ok := l.(*CodeSignature); ok {
			return s
		}
	}
	return nil
}

// DyldExportsTrie returns the dyld export trie load command, or nil if no dyld info exists.
func (f *File) DyldExportsTrie() *DyldExportsTrie {
	for _, l := range f.Loads {
		if s, ok := l.(*DyldExportsTrie); ok {
			return s
		}
	}
	return nil
}

func (f *File) loadDyldExportsTrieData(
	state *fixupState, dxt *DyldExportsTrie,
) ([]byte, error) {
	return f.cachedExportTrie(&state.exports, func() ([]byte, error) {
		return f.readExportsTrie(dxt)
	})
}

// GetDyldExport returns the export of a symbol in the dyld export trie
func (f *File) GetDyldExport(symbol string) (*trie.TrieExport, error) {
	return f.readDyldExport(f.fixupState(), symbol)
}

func (f *File) readDyldExport(state *fixupState, symbol string) (*trie.TrieExport, error) {
	dxt := f.DyldExportsTrie()
	if dxt == nil {
		return nil, fmt.Errorf("macho does not contain LC_DYLD_EXPORTS_TRIE")
	}
	data, err := f.loadDyldExportsTrieData(state, dxt)
	if err != nil {
		return nil, err
	}
	return f.findTrieExport(data, symbol)
}

func (f *File) readExportsTrie(dxt *DyldExportsTrie) ([]byte, error) {
	data, err := f.readPayload(uint64(dxt.Offset), uint64(dxt.Size))
	if err != nil {
		return nil, fmt.Errorf("failed to read %s data at offset=%#x; %v",
			types.LC_DYLD_EXPORTS_TRIE, dxt.Offset, err)
	}
	return data, nil
}

// DyldExports returns the dyld export trie symbols
func (f *File) DyldExports() ([]trie.TrieExport, error) {
	exports, err := f.loadExports()
	if len(exports) > 0 {
		f.exportsExposed.Store(true)
	}
	return exports, err
}

// parsedExports returns the exports if loadExports has parsed them, or nil.
func (f *File) parsedExports() []trie.TrieExport {
	f.fixupsMu.Lock()
	defer f.fixupsMu.Unlock()
	return f.exp
}

// loadExports is DyldExports for callers that keep the exports private and
// unchanged.
func (f *File) loadExports() ([]trie.TrieExport, error) {
	f.fixupsMu.Lock()
	defer f.fixupsMu.Unlock()
	if f.exp != nil {
		return f.exp, nil
	}
	if dxt := f.DyldExportsTrie(); dxt != nil {
		if dxt.Size == 0 {
			return []trie.TrieExport{}, nil
		}
		data, err := f.readExportsTrie(dxt)
		if err != nil {
			return nil, err
		}
		exports, err := trie.ParseTrieExports(bytes.NewReader(data), f.GetBaseAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to parse %s: %v", types.LC_DYLD_EXPORTS_TRIE, err)
		}
		f.exp = exports
		return exports, nil
	}

	return nil, fmt.Errorf("macho does not contain LC_DYLD_EXPORTS_TRIE")
}

// HasFixups does macho contain a LC_DYLD_CHAINED_FIXUPS load command
func (f *File) HasFixups() bool {
	return f.HasDyldChainedFixups() || f.HasDyldInfoOnly()
}

func (f *File) HasDyldChainedFixups() bool {
	for _, l := range f.Loads {
		if _, ok := l.(*DyldChainedFixups); ok {
			return true
		}
	}
	return false
}
func (f *File) HasDyldInfoOnly() bool {
	for _, l := range f.Loads {
		if _, ok := l.(*DyldInfoOnly); ok {
			return true
		}
	}
	return false
}

// DyldChainedFixups returns the dyld chained fixups.
func (f *File) DyldChainedFixups() (*fixupchains.DyldChainedFixups, error) {
	return f.chainedFixups(f.fixupState())
}

func (f *File) chainedFixups(state *fixupState) (*fixupchains.DyldChainedFixups, error) {
	return buildOnce(f, &state.chained, func() (*fixupchains.DyldChainedFixups, error) {
		for _, l := range f.Loads {
			if cmd, ok := l.(*DyldChainedFixups); ok {
				dcf, err := f.parseDyldChainedFixups(cmd)
				// A reset since then cleared the format for the next parse to set.
				if err == nil && len(dcf.Starts) > 0 && state == f.fixups.Load() {
					f.vma.ChainedPointerFormat = uint16(dcf.Starts[0].PointerFormat)
				}
				return dcf, err
			}
		}
		return nil, fmt.Errorf("macho does not contain LC_DYLD_CHAINED_FIXUPS")
	})
}

func (f *File) parseDyldChainedFixups(
	cmd *DyldChainedFixups,
) (*fixupchains.DyldChainedFixups, error) {
	data, err := f.readPayload(uint64(cmd.Offset), uint64(cmd.Size))
	if err != nil {
		return nil, fmt.Errorf("failed to read DyldChainedFixups data at offset=%#x; %v",
			cmd.Offset, err)
	}
	dcf := fixupchains.NewChainedFixups(bytes.NewReader(data), &f.cr, f.ByteOrder)
	if err := dcf.ParseStarts(); err != nil {
		return nil, fmt.Errorf("failed to parse dyld chained fixup starts: %v", err)
	}
	segs := f.Segments() // the caller may have changed them
	if f.segmentsExcluded {
		segs = f.allSegments
	}
	if err := placeChainedStarts(dcf, segs); err != nil {
		return nil, fmt.Errorf("failed to parse dyld chained fixup starts: %w", err)
	}
	if err := dcf.EnsureImports(); err != nil {
		return nil, fmt.Errorf("failed to parse dyld chained fixup imports: %v", err)
	}
	return dcf, nil
}

// placeChainedStarts gives the starts of each segment its place in the file.
func placeChainedStarts(dcf *fixupchains.DyldChainedFixups, segs Segments) error {
	for idx := range dcf.Starts {
		start := &dcf.Starts[idx]
		if idx >= len(segs) {
			if slices.ContainsFunc(start.PageStarts, isChainStart) {
				return fmt.Errorf("chain starts of segment %d are outside the %d segments",
					idx, len(segs))
			}
			continue
		}
		if start.PageStarts != nil {
			// Replacing SegmentOffset(vmaddr) with FileOffset
			// (for static analysis of binaries with split segs
			// since we aren't actually loading the MachO
			// ref: void Adjustor<P>::adjustChainedFixups() in
			// dyld-750.6/dyld3/shared-cache/AdjustDylibSegments.cpp
			start.SetSegment(segs[idx].Offset, min(segs[idx].Memsz, segs[idx].Filesz))
		}
	}
	dcf.ResetSegmentIndex()
	return nil
}

func isChainStart(start fixupchains.DCPtrStart) bool {
	return start != fixupchains.DYLD_CHAINED_PTR_START_NONE
}

type splitSegHandler = func(
	fromSectionIndex, fromSectionOffset, toSectionIndex, toSectionOffset uint64,
	kind types.SplitInfoKind,
)

func (f *File) ForEachV2SplitSegReference(handler func(fromSectionIndex, fromSectionOffset, toSectionIndex, toSectionOffset uint64, kind types.SplitInfoKind)) error {
	for _, l := range f.Loads {
		si, ok := l.(*SplitInfo)
		if !ok {
			continue
		}
		if si.Size == 0 {
			return nil
		}
		data, err := f.readPayload(uint64(si.Offset), uint64(si.Size))
		if err != nil {
			return fmt.Errorf("failed to read %s data at offset=%#x; %v",
				types.LC_SEGMENT_SPLIT_INFO, si.Offset, err)
		}
		if data[0] != types.DYLD_CACHE_ADJ_V2_FORMAT {
			return nil
		}
		r := splitSegReader{r: bytes.NewReader(data[1:]), handler: handler}
		if err := r.forEachReference(); err != nil {
			return err
		}
	}
	return nil
}

// splitSegReader reads LC_SEGMENT_SPLIT_INFO data. After an error it reads
// nothing more, and every number is 0.
type splitSegReader struct {
	r       *bytes.Reader
	handler splitSegHandler
	err     error

	fromSection, toSection, toOffset uint64
}

func (s *splitSegReader) uleb(name string) uint64 {
	if s.err != nil {
		return 0
	}
	value, err := trie.ReadUleb128(s.r)
	if err != nil {
		s.err = fmt.Errorf("failed to read LC_SEGMENT_SPLIT_INFO %s: %v", name, err)
		return 0
	}
	return value
}

func (s *splitSegReader) forEachReference() error {
	for i := s.uleb("SectionCount"); i > 0 && s.err == nil; i-- {
		s.fromSection = s.uleb("fromSectionIndex")
		s.toSection = s.uleb("toSectionIndex")
		s.toOffset = 0
		for j := s.uleb("toOffsetCount"); j > 0 && s.err == nil; j-- {
			s.toOffset += s.uleb("toSectionDelta")
			for k := s.uleb("fromOffsetCount"); k > 0 && s.err == nil; k-- {
				s.references()
			}
		}
	}
	return s.err
}

// references passes the references of one kind to the handler.
func (s *splitSegReader) references() {
	kind := s.uleb("kind")
	if kind > 13 {
		s.err = fmt.Errorf("invalid LC_SEGMENT_SPLIT_INFO kind: %d", kind)
		return
	}
	var fromOffset uint64
	for i := s.uleb("fromSectDeltaCount"); i > 0; i-- {
		fromOffset += s.uleb("delta")
		if s.err != nil {
			return
		}
		s.handler(s.fromSection, fromOffset, s.toSection, s.toOffset, types.SplitInfoKind(kind))
	}
}

func (f *File) GetEmbeddedInfoPlist() ([]byte, error) {
	infoSec := f.Section("__TEXT", "__info_plist")
	if infoSec == nil {
		return nil, fmt.Errorf("no __TEXT.__info_plist section")
	}
	data, err := infoSec.Data()
	if err != nil {
		return nil, fmt.Errorf("failed to read __TEXT.__info_plist section data: %v", err)
	}
	return data, nil
}

const (
	BitcodeWrapperMagic = 0x0b17c0de
	RawBitcodeMagic     = 0xdec04342 // 'BC' 0xc0de
)

type BitstreamWrapperHeader struct {
	Magic   uint32
	Version uint32
	Offset  uint32
	Size    uint32
	CPUType uint32
}

func (f *File) GetEmbeddedLLVMBitcode() (*xar.Reader, error) {
	llvmBundle := f.Section("__LLVM", "__bundle")
	if llvmBundle == nil {
		return nil, fmt.Errorf("no %s.%s section", "__LLVM", "__bundle")
	}
	data, err := llvmBundle.Data()
	if err != nil {
		return nil, fmt.Errorf("failed to read %s.%s section data: %v", llvmBundle.Seg, llvmBundle.Name, err)
	}
	return xar.NewReader(bytes.NewReader(data), int64(len(data)))
	// if err != nil {
	// 	return nil, fmt.Errorf("failed to create xar reader: %v", err)
	// }

	// if xr.HasSignature() {
	// 	fmt.Println(xr.Certificates)
	// }

	// for _, xf := range xr.File {
	// 	fmt.Printf("name: %s, type: %v, info: %v, valid_checksum: %t\n", xf.Name, xf.Type, xf.Info, xf.VerifyChecksum())
	// 	f, err := xf.Open()
	// 	if err != nil {
	// 		return nil, fmt.Errorf("failed to open xar file: %v", err)
	// 	}
	// 	data, err := io.ReadAll(f)
	// 	if err != nil {
	// 		return nil, fmt.Errorf("failed to read xar file: %v", err)
	// 	}
	// 	var header BitstreamWrapperHeader
	// 	if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, &header); err != nil {
	// 		return nil, fmt.Errorf("failed to read bitstream wrapper header: %v", err)
	// 	}
	// 	_ = header
	// 	os.WriteFile(xf.Name, data, 0644)
	// 	f.Close()
	// }
}

// DWARF returns the DWARF debug information for the Mach-O file.
func (f *File) DWARF() (*dwarf.Data, error) {
	// There are many other DWARF sections, but these
	// are the ones the debug/dwarf package uses.
	// Don't bother loading others.
	var dat = map[string][]byte{"abbrev": nil, "info": nil, "str": nil, "line": nil, "ranges": nil}
	for _, s := range f.Sections {
		suffix := dwarfSuffix(s)
		if _, ok := dat[suffix]; !ok {
			continue
		}
		b, err := dwarfSectionData(s)
		if err != nil {
			return nil, err
		}
		dat[suffix] = b
	}

	d, err := dwarf.New(dat["abbrev"], nil, nil, dat["info"], dat["line"], nil, dat["ranges"], dat["str"])
	if err != nil {
		return nil, err
	}
	if err := f.addDWARFSections(d, dat); err != nil {
		return nil, err
	}
	if err := f.addAppleHashes(d, dat); err != nil {
		return nil, err
	}
	return d, nil
}

// addDWARFSections adds the DWARF4 .debug_types sections and DWARF5 sections
// that are not in loaded.
func (f *File) addDWARFSections(d *dwarf.Data, loaded map[string][]byte) error {
	for i, s := range f.Sections {
		suffix := dwarfSuffix(s)
		if suffix == "" {
			continue
		}
		if _, ok := loaded[suffix]; ok {
			continue
		}
		b, err := dwarfSectionData(s)
		if err != nil {
			return err
		}
		switch suffix {
		case "types":
			err = d.AddTypes(fmt.Sprintf("types-%d", i), b)
		case "names":
			err = d.AddNames(suffix, b)
		default:
			err = d.AddSection(".debug_"+suffix, b)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// addAppleHashes adds the Apple HASH tables .apple_names, .apple_types,
// .apple_namespaces and .apple_objc, each once.
func (f *File) addAppleHashes(d *dwarf.Data, loaded map[string][]byte) error {
	for _, s := range f.Sections {
		suffix, ok := strings.CutPrefix(s.Name, "__apple_")
		if !ok || suffix == "" {
			continue
		}
		if _, ok := loaded[suffix]; ok {
			continue
		}
		b, err := dwarfSectionData(s)
		if err != nil {
			return err
		}
		loaded[suffix] = b
		// TODO: finish implementing this.
		if err := d.AddHashes(suffix, b); err != nil {
			return err
		}
	}
	return nil
}

// dwarfSuffix returns the name of a DWARF section without its prefix, or an
// empty string for other sections.
func dwarfSuffix(s *types.Section) string {
	sectname := s.Name
	var pfx int
	switch {
	case strings.HasPrefix(sectname, "__debug_"):
		pfx = 8
	case strings.HasPrefix(sectname, "__zdebug_"):
		pfx = 9
	default:
		return ""
	}
	// Mach-O executables truncate section names to 16 characters, mangling some DWARF sections.
	// As of DWARFv5 these are the only problematic section names (see DWARFv5 Appendix G).
	for _, longname := range []string{
		"__debug_str_offsets",
		"__zdebug_line_str",
		"__zdebug_loclists",
		"__zdebug_pubnames",
		"__zdebug_pubtypes",
		"__zdebug_rnglists",
		"__zdebug_str_offsets",
	} {
		if sectname == longname[:16] {
			sectname = longname
			break
		}
	}
	return sectname[pfx:]
}

func dwarfSectionData(s *types.Section) ([]byte, error) {
	b, err := s.Data()
	if err != nil && uint64(len(b)) < s.Size {
		return nil, err
	}
	if len(b) < 12 || string(b[:4]) != "ZLIB" {
		return b, nil
	}
	dlen := binary.BigEndian.Uint64(b[4:12])
	r, err := zlib.NewReader(bytes.NewReader(b[12:]))
	if err != nil {
		return nil, err
	}
	data, err := saferio.ReadData(r, dlen)
	if err != nil {
		return nil, fmt.Errorf("failed to uncompress section %s.%s to its declared %#x bytes: %w",
			s.Seg, s.Name, dlen, err)
	}
	if err := r.Close(); err != nil {
		return nil, err
	}
	return data, nil
}

// GetBindInfo returns the binds of LC_DYLD_INFO(_ONLY). The result, or the
// error if the bind info is malformed, is kept until ResetFixupsCache.
func (f *File) GetBindInfo() (types.Binds, error) {
	info, err := f.bindInfo(f.fixupState())
	if err != nil {
		return nil, err
	}
	info.exposed.Store(true)
	return info.binds, nil
}

func (f *File) bindInfo(state *fixupState) (*bindInfo, error) {
	info, err := buildOnce(f, &state.binds, func() (*bindInfo, error) {
		dinfo := f.anyDyldInfo()
		if dinfo == nil {
			return nil, ErrMachODyldInfoNotFound
		}
		binds, err := f.readBindInfo(dinfo)
		return &bindInfo{binds: binds, err: err}, nil
	})
	if err != nil {
		return nil, err
	}
	return info, info.err
}

// anyDyldInfo returns LC_DYLD_INFO or else LC_DYLD_INFO_ONLY, or nil if
// neither exists.
func (f *File) anyDyldInfo() *DyldInfo {
	if dinfo := f.DyldInfo(); dinfo != nil {
		return dinfo
	}
	if only := f.DyldInfoOnly(); only != nil {
		return &only.DyldInfo
	}
	return nil
}

// readBindInfo returns no binds unless every list can be read.
func (f *File) readBindInfo(dinfo *DyldInfo) (types.Binds, error) {
	var binds types.Binds
	for _, list := range []struct {
		name      string
		off, size uint32
		kind      types.BindKind
	}{
		{"bind", dinfo.BindOff, dinfo.BindSize, types.BIND_KIND},
		{"weak bind", dinfo.WeakBindOff, dinfo.WeakBindSize, types.WEAK_KIND},
		{"lazy bind", dinfo.LazyBindOff, dinfo.LazyBindSize, types.LAZY_KIND},
	} {
		if list.size == 0 {
			continue
		}
		dat, err := f.readPayload(uint64(list.off), uint64(list.size))
		if err != nil {
			return nil, fmt.Errorf("failed to read %s info: %v", list.name, err)
		}
		bs, err := f.parseBinds(bytes.NewReader(dat), list.kind)
		if err != nil {
			return nil, err
		}
		binds = append(binds, bs...)
	}
	return binds, nil
}

// GetRebaseInfo returns the rebases of LC_DYLD_INFO(_ONLY). The result, or the
// error if the rebase info is malformed, is kept until ResetFixupsCache.
func (f *File) GetRebaseInfo() ([]types.Rebase, error) {
	return f.rebaseInfo(f.fixupState())
}

func (f *File) rebaseInfo(state *fixupState) ([]types.Rebase, error) {
	info, err := buildOnce(f, &state.rebases, func() (*rebaseInfo, error) {
		dinfo := f.anyDyldInfo()
		if dinfo == nil {
			return nil, ErrMachODyldInfoNotFound
		}
		rebases, err := f.readRebaseInfo(dinfo)
		return &rebaseInfo{rebases: rebases, err: err}, nil
	})
	if err != nil {
		return nil, err
	}
	return info.rebases, info.err
}

func (f *File) readRebaseInfo(dinfo *DyldInfo) ([]types.Rebase, error) {
	if dinfo.RebaseSize == 0 {
		return nil, nil
	}
	dat, err := f.readPayload(uint64(dinfo.RebaseOff), uint64(dinfo.RebaseSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read rebase info: %v", err)
	}
	return f.parseRebase(bytes.NewReader(dat))
}

func (f *File) GetExports() ([]trie.TrieExport, error) {
	dinfo := f.anyDyldInfo()
	if dinfo == nil {
		return nil, ErrMachODyldInfoNotFound
	}
	if dinfo.ExportSize == 0 {
		return nil, nil
	}
	dat, err := f.readPayload(uint64(dinfo.ExportOff), uint64(dinfo.ExportSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read export info: %v", err)
	}
	return trie.ParseTrieExports(bytes.NewReader(dat), f.GetBaseAddress())
}

// ImportedSymbols returns the names of all symbols
// referred to by the binary f that are expected to be
// satisfied by other libraries at dynamic load time.
func (f *File) ImportedSymbols() ([]Symbol, error) {
	if f.Dysymtab == nil || f.Symtab == nil {
		return nil, &FormatError{0, "missing symbol table", nil}
	}

	st := f.Symtab
	dt := f.Dysymtab
	undefined, err := undefinedSymbols(st.Syms, &dt.DysymtabCmd)
	if err != nil {
		return nil, &FormatError{0, err.Error(), nil}
	}
	var all []Symbol
	all = append(all, undefined...)
	return all, nil
}

// undefinedSymbols returns the part of syms that the dynamic symbol table
// command declares undefined.
func undefinedSymbols(syms []Symbol, hdr *types.DysymtabCmd) ([]Symbol, error) {
	start, count := uint64(hdr.Iundefsym), uint64(hdr.Nundefsym)
	if start > uint64(len(syms)) {
		return nil, fmt.Errorf("undefined symbols index in dynamic symbol table command "+
			"is greater than symbol table length (%d > %d)", start, len(syms))
	}
	if start+count > uint64(len(syms)) {
		return nil, fmt.Errorf("number of undefined symbols after index in dynamic symbol table "+
			"command is greater than symbol table length (%d > %d)", start+count, len(syms))
	}
	return syms[start : start+count], nil
}

// ImportedSymbolNames returns the names of all symbols
// referred to by the binary f that are expected to be
// satisfied by other libraries at dynamic load time.
func (f *File) ImportedSymbolNames() ([]string, error) {
	var all []string

	syms, err := f.ImportedSymbols()
	if err != nil {
		return nil, fmt.Errorf("failed to get imported symbols: %v", err)
	}

	for _, s := range syms {
		all = append(all, s.Name)
	}

	return all, nil
}

// ImportedLibraries returns the paths of all libraries
// referred to by the binary f that are expected to be
// linked with the binary at dynamic link time.
func (f *File) ImportedLibraries() []string {
	var all []string
	for _, l := range f.Loads {
		switch v := l.(type) {
		case *LoadDylib:
			all = append(all, v.Name)
		case *WeakDylib:
			all = append(all, v.Name)
		case *ReExportDylib:
			all = append(all, v.Name)
		case *UpwardDylib:
			all = append(all, v.Name)
		case *LazyLoadDylib:
			all = append(all, v.Name)
		}
	}
	return all
}

// LibraryOrdinalName returns the depancy library oridnal's name
func (f *File) LibraryOrdinalName(libraryOrdinal int) string {
	if libraryOrdinal > 0 {
		dylibs := f.ImportedLibraries()
		if libraryOrdinal > len(dylibs) {
			return "ordinal-too-large"
		}
		return filepath.Base(dylibs[libraryOrdinal-1])
	}

	switch libraryOrdinal {
	case types.BIND_SPECIAL_DYLIB_SELF:
		return "this-image"
	case types.BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE:
		return "main-executable"
	case types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP:
		return "flat-namespace"
	case types.BIND_SPECIAL_DYLIB_WEAK_LOOKUP:
		return "weak-coalesce"
	default:
		return "unknown-ordinal"
	}
}

func (f *File) findDefinedSymtabAddress(symbol string) (uint64, bool) {
	if f.Symtab == nil {
		return 0, false
	}
	for _, sym := range f.Symtab.Syms {
		if !sym.Type.IsDebugSym() && !sym.Type.IsUndefinedSym() &&
			strings.EqualFold(sym.Name, symbol) {
			return sym.Value, true
		}
	}
	return 0, false
}

func (f *File) FindSymbolAddress(symbol string) (uint64, error) {
	if addr, ok := f.findDefinedSymtabAddress(symbol); ok {
		return addr, nil
	}
	if exp, ok := f.findLocalExport(f.fixupState(), symbol); ok {
		return exp.Address, nil
	}
	exports, err := f.GetExports()
	if err != nil && err != ErrMachODyldInfoNotFound {
		return 0, fmt.Errorf("failed to get exports: %v", err)
	}
	for _, sym := range exports {
		if strings.EqualFold(sym.Name, symbol) {
			return sym.Address, nil
		}
	}
	if f.Symtab == nil {
		return 0, &FormatError{0, "missing symbol table", nil}
	}
	return 0, fmt.Errorf("symbol not found in macho symtab")
}

// FindAddressSymbols returns the symbols at addr: those of the symbol table in
// table order, then those of the export trie in trie order.
//
// The first call indexes Symtab.Syms by address. Later calls index it again if
// it was replaced or reordered or its length changed, but they can miss a Value
// that was changed in place. They do see changes to the other fields.
func (f *File) FindAddressSymbols(addr uint64) ([]Symbol, error) {
	if f.Symtab == nil {
		return nil, &FormatError{0, "missing symbol table", nil}
	}
	syms := f.symtabSymbolsAt(addr)
	if dxt := f.DyldExportsTrie(); dxt != nil && dxt.Size > 0 {
		exports, err := f.loadExports()
		if err != nil {
			return nil, fmt.Errorf("failed to get exports: %v", err)
		}
		syms = f.appendExportsAt(syms, exports, addr)
	}
	if len(syms) > 0 {
		return syms, nil
	}
	return nil, fmt.Errorf("symbol(s) not found in macho symtab for addr %#x", addr)
}

func (f *File) symtabSymbolsAt(addr uint64) []Symbol {
	if f.Symtab == nil {
		return nil
	}
	var syms []Symbol
	for _, entry := range entriesAt(&f.symbolsByAddr, f.Symtab.Syms,
		func(s *Symbol) uint64 { return s.Value }, addr) {
		syms = append(syms, f.Symtab.Syms[entry.position])
	}
	return syms
}

// appendExportsAt appends the exports at addr, which must be those of f.
func (f *File) appendExportsAt(syms []Symbol, exports []trie.TrieExport, addr uint64) []Symbol {
	if f.exportsExposed.Load() {
		for i := range exports {
			if exports[i].Address == addr {
				syms = append(syms, Symbol{Name: exports[i].Name, Value: addr})
			}
		}
		return syms
	}
	for _, entry := range entriesAt(&f.exportsByAddr, exports,
		func(e *trie.TrieExport) uint64 { return e.Address }, addr) {
		syms = append(syms, Symbol{Name: exports[entry.position].Name, Value: addr})
	}
	return syms
}

// SetSwiftAutoDemangle toggles automatic demangling of Swift metadata strings when parsing structures.
func (f *File) SetSwiftAutoDemangle(enabled bool) {
	f.swiftAutoDemangle = enabled
}

// SwiftAutoDemangle reports whether Swift metadata strings are automatically demangled.
func (f *File) SwiftAutoDemangle() bool {
	return f.swiftAutoDemangle
}
