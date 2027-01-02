package objcreader

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"

	"github.com/blacktop/go-macho/internal/saferio"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/objc"
)

// Source supplies the active Mach-O image and its address/Swift decoding services.
// Implementations must expose the live reader and layout rather than a stale snapshot.
type Source interface {
	ByteOrder() binary.ByteOrder
	DataReader() types.MachoReader
	Sections() []*types.Section
	SegmentNames() []string
	Section(string, string) *types.Section
	PointerSize() uint64
	RelativeSelectorBase() uint64
	ConvertPointer(uint64) uint64
	ResolveSlotPointer(uint64, uint64) uint64
	GetOffset(uint64) (uint64, error)
	CheckFileData(uint64, uint64) error
	HasFileData(uint64, uint64) bool
	HasZeroFillData(uint64, uint64) bool
	AddressResolvable(uint64) bool
	GetCString(uint64) (string, error)
	GetUTF16String(uint64, uint64) (string, error)
	CStringUnavailable(error) bool
	GetPointerAtAddress(uint64) (uint64, error)
	GetSlidPointerAtAddress(uint64) (uint64, error)
	GetBindName(uint64) (string, error)
	GetBindNameAt(uint64, uint64) (string, error)
	BindNameUnavailable(error) bool
	ObjCClassSymbol(uint64) (string, error)
	HasFixups() bool
	SwiftSymbolicName(uint64) (string, error)
	SwiftASCIITypeGuess(uint64) (string, bool)
	SwiftFieldTypesForClass(string) (map[string]string, error)
	SymbolicMangledNameStringRef(uint64) (string, error)
}

// Reader parses Objective-C metadata and owns the per-image ObjC cache.
type Reader struct {
	Source
	mu                          sync.Mutex
	objc                        map[uint64]any
	protocols                   map[uint64]*objc.Protocol
	objcRuntimeOnce             sync.Once
	objcHasNonFragileRuntime    bool
	objcHasFragileRuntime       bool
	objcSelectorBaseUnavailable bool
	objcStubsOnce               sync.Once
	objcStubsErr                error
}

// New returns a Reader that parses Objective-C metadata from source.
func New(source Source) *Reader {
	return &Reader{
		Source:    source,
		objc:      make(map[uint64]any),
		protocols: make(map[uint64]*objc.Protocol),
	}
}

var ErrObjcSectionNotFound = errors.New("missing required ObjC section")

var ErrObjcSectionNEmpty = errors.New("required ObjC section is empty")

var ErrObjcFragileRuntimeUnsupported = errors.New(
	"objective-c fragile runtime metadata is unsupported")

// ErrObjCSelectorBaseUnavailable indicates a relative ObjC method list whose
// selectors are offsets into the shared cache's global selector-string table,
// which is not present when parsing a dylib in isolation (e.g. one extracted
// from a dyld_shared_cache). Such method names can only be resolved against the
// full cache.
var ErrObjCSelectorBaseUnavailable = errors.New(
	"ObjC relative method selectors require the shared cache's selector base, " +
		"which is unavailable in a standalone dylib")

var legacyObjCSectionNames = map[string]struct{}{
	"__image_info":     {},
	"__module_info":    {},
	"__class":          {},
	"__meta_class":     {},
	"__protocol":       {},
	"__protocol_ext":   {},
	"__category":       {},
	"__class_vars":     {},
	"__instance_vars":  {},
	"__cls_refs":       {},
	"__message_refs":   {},
	"__symbols":        {},
	"__sel_refs":       {},
	"__string_object":  {},
	"__class_names":    {},
	"__meth_var_names": {},
	"__meth_var_types": {},
	"__selector_strs":  {},
}

var (
	errObjCCycle = errors.New("record refers to itself")
	errObjCDepth = errors.New("records are nested too deeply")
)

// maxObjCDepth bounds how deep classes and protocols nest in one read. Reading
// them recurses, and overflowing the goroutine stack ends the process. Of the
// 97,029 classes and 14,749 protocols that 21 macOS 27.4 UI frameworks load, the
// deepest superclass chain has 10 classes and the deepest protocol nests 7.
const maxObjCDepth = 1024

// activeAddrs holds the addresses of the records one read is in the middle of.
// Each top-level read owns its set, so concurrent reads of the same record are
// not mistaken for a cycle.
type activeAddrs map[uint64]struct{}

func (a activeAddrs) enter(addr uint64) error {
	if _, ok := a[addr]; ok {
		return fmt.Errorf("cycle at vmaddr %#x: %w", addr, errObjCCycle)
	}
	if len(a) >= maxObjCDepth {
		return fmt.Errorf("record at vmaddr %#x is below %d others: %w", addr, len(a), errObjCDepth)
	}
	a[addr] = struct{}{}
	return nil
}

func (a activeAddrs) leave(addr uint64) { delete(a, addr) }

func isLegacyObjCSectionName(name string) bool {
	_, ok := legacyObjCSectionNames[strings.ToLower(name)]
	return ok
}

func (f *Reader) readObjCData(addr uint64, data []byte) error {
	if err := f.CheckFileData(addr, uint64(len(data))); err != nil {
		return err
	}
	return f.readObjCBytes(addr, data)
}

func (f *Reader) readOptionalObjCData(addr uint64, data []byte) (bool, error) {
	if f.CheckFileData(addr, uint64(len(data))) != nil {
		return false, nil
	}
	err := f.readObjCBytes(addr, data)
	return err == nil, err
}

// readObjCBytes requires the caller to validate the complete address range.
func (f *Reader) readObjCBytes(addr uint64, data []byte) error {
	n, err := f.DataReader().ReadAtAddr(data, addr)
	if err == io.EOF && n == len(data) { // the range ends at the end of the data
		return nil
	}
	if err == nil && n != len(data) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// readSection reads the data of a section. The size is only what the file
// declares, so memory grows with the data that is really there. An empty section
// can start where its segment ends, which is not an address of the segment.
func (f *Reader) readSection(sec *types.Section) ([]byte, error) {
	if sec.Size == 0 {
		return []byte{}, nil
	}
	if err := f.DataReader().SeekToAddr(sec.Addr); err != nil {
		return nil, fmt.Errorf("failed to seek to %s addr %#x: %v", sec.Name, sec.Addr, err)
	}
	return f.readSectionHere(sec)
}

// readSectionHere is readSection for a reader that is at the section already.
func (f *Reader) readSectionHere(sec *types.Section) ([]byte, error) {
	data, err := saferio.ReadData(f.DataReader(), sec.Size)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s.%s data (%#x bytes): %v",
			sec.Seg, sec.Name, sec.Size, err)
	}
	return data, nil
}

// addrReaderAt reads at offsets from a virtual address.
type addrReaderAt struct {
	f    *Reader
	addr uint64
}

func (r addrReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if end := uint64(off) + uint64(len(p)); end > 0 && end-1 > math.MaxUint64-r.addr {
		return 0, io.ErrUnexpectedEOF
	}
	if err := r.f.readObjCBytes(r.addr+uint64(off), p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *Reader) PutObjC(addr uint64, obj any) {
	f.mu.Lock()
	f.objc[addr] = obj
	f.mu.Unlock()
}

func (f *Reader) GetObjC(addr uint64) (any, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	val, ok := f.objc[addr]
	return val, ok
}

func (f *Reader) getCStringWithFallback(
	addr uint64, label string, allowSwift bool,
) (string, error) {
	str, err := f.GetCString(addr)
	if err == nil {
		return str, nil
	}
	if f.CStringUnavailable(err) {
		if allowSwift {
			if swiftStr, swiftErr := f.SwiftSymbolicName(addr); swiftErr == nil {
				return swiftStr, nil
			}
			return fmt.Sprintf("@\"SwiftUnresolved_0x%x\"", addr), nil
		}
		return fmt.Sprintf("/* unresolved %s at %#x */", label, addr), nil
	}
	return "", err
}

func (f *Reader) hasObjCNonFragileRuntime() bool {
	f.detectObjCRuntimeKinds()
	return f.objcHasNonFragileRuntime
}

func (f *Reader) hasObjCFragileRuntime() bool {
	f.detectObjCRuntimeKinds()
	return f.objcHasFragileRuntime
}

func (f *Reader) detectObjCRuntimeKinds() {
	f.objcRuntimeOnce.Do(func() {
		for _, sec := range f.Sections() {
			if strings.HasPrefix(sec.Seg, "__DATA") && strings.HasPrefix(sec.Name, "__objc_") {
				f.objcHasNonFragileRuntime = true
			}
			if strings.EqualFold(sec.Seg, "__OBJC") && isLegacyObjCSectionName(sec.Name) {
				f.objcHasFragileRuntime = true
			}
			if f.objcHasNonFragileRuntime && f.objcHasFragileRuntime {
				return
			}
		}
	})
}

func (f *Reader) ensureObjCNonFragileRuntime(api string) error {
	f.detectObjCRuntimeKinds()
	if f.objcHasFragileRuntime && !f.objcHasNonFragileRuntime {
		return fmt.Errorf(
			"%s requires the Objective-C non-fragile runtime: %w",
			api, ErrObjcFragileRuntimeUnsupported)
	}
	return nil
}

// ObjCSelectorBaseUnavailable reports whether ObjC parsing encountered a
// relative method list whose selectors are offsets into the shared cache's
// global selector-string table. That table is absent when a dylib is parsed in
// isolation (e.g. extracted from a dyld_shared_cache), so such method names
// cannot be resolved without the full cache. See [ErrObjCSelectorBaseUnavailable].
func (f *Reader) ObjCSelectorBaseUnavailable() bool {
	return f.objcSelectorBaseUnavailable
}
