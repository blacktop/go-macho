package objcreader

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	"github.com/blacktop/go-macho/internal/saferio"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/objc"
)

// GetCFStrings returns the Objective-C CFStrings
func (f *Reader) GetCFStrings() ([]objc.CFString, error) {
	var cfstrings []objc.CFString
	literals := cstringSections{f: f, texts: make(map[*types.Section]string)}
	for _, sec := range f.sectionsNamed("__cfstring") {
		records, err := f.readCFStringRecords(sec)
		if err != nil {
			return nil, err
		}
		for i := range records {
			if err := f.resolveCFString(&records[i], literals); err != nil {
				return nil, err
			}
		}
		cfstrings = append(cfstrings, records...)
	}
	return cfstrings, nil
}

// sectionsNamed returns every section with the given name once, whatever segments
// their headers name. Looking them up by segment name can miss one, because two
// sections can lead to the same name. An object file, whose only segment has no
// name, has none.
func (f *Reader) sectionsNamed(name string) []*types.Section {
	hasName := func(segment string) bool { return segment != "" }
	if !slices.ContainsFunc(f.SegmentNames(), hasName) {
		return nil
	}
	var secs []*types.Section
	for _, sec := range f.Sections() {
		if sec.Name == name {
			secs = append(secs, sec)
		}
	}
	return secs
}

// readCFStringRecords reads the records of a __cfstring section as they are in
// the file.
func (f *Reader) readCFStringRecords(sec *types.Section) ([]objc.CFString, error) {
	dat, err := f.readSection(sec)
	if err != nil {
		return nil, err
	}
	const recordSize = 32 // Four uint64 fields in CFString64Type.
	records := make([]objc.CFString, len(dat)/recordSize)
	for i := range records {
		record := dat[i*recordSize : (i+1)*recordSize]
		records[i].CFString64Type = objc.CFString64Type{
			IsaVMAddr: f.ByteOrder().Uint64(record[0:8]),
			Info:      f.ByteOrder().Uint64(record[8:16]),
			Data:      f.ByteOrder().Uint64(record[16:24]),
			Length:    f.ByteOrder().Uint64(record[24:32]),
		}
		records[i].Address = sec.Addr + uint64(i*recordSize)
	}
	return records, nil
}

// resolveCFString converts the pointers of a record and reads what they refer to.
func (f *Reader) resolveCFString(s *objc.CFString, literals cstringSections) error {
	s.IsaVMAddr = f.ConvertPointer(s.IsaVMAddr)
	if bind, err := f.GetBindName(s.IsaVMAddr); err == nil {
		s.ISA = bind
	}
	s.Data = f.ConvertPointer(s.Data)
	if s.Data == 0 {
		return fmt.Errorf("unhandled cstring parse case where data is 0") // TODO: finish this
	}
	// Check encoding from Info field and use appropriate string reader
	var err error
	if s.IsUTF16() {
		s.Name, err = f.GetUTF16String(s.Data, s.Length)
	} else {
		s.Name, err = literals.read(s.Data)
	}
	if err != nil {
		return fmt.Errorf("failed to read cfstring: %v", err)
	}
	if c, ok := f.GetObjC(s.IsaVMAddr); ok {
		s.Class = c.(*objc.Class)
	}
	return nil
}

// cstringSections reads C strings from whole sections of literals, each of
// which it reads once. A section that cannot be read has an empty text, so that
// its strings are read by address without trying the section again.
type cstringSections struct {
	f     *Reader
	texts map[*types.Section]string
}

func (c cstringSections) read(addr uint64) (string, error) {
	for _, sec := range c.f.Sections() {
		if !sec.Flags.IsCstringLiterals() || addr < sec.Addr || addr-sec.Addr >= sec.Size {
			continue
		}
		if s, ok := literalAt(c.text(sec), addr-sec.Addr); ok {
			return s, nil
		}
		break
	}
	return c.f.GetCString(addr)
}

func (c cstringSections) text(sec *types.Section) string {
	text, ok := c.texts[sec]
	if !ok {
		if dat, err := saferio.ReadDataAt(addrReaderAt{c.f, sec.Addr}, sec.Size, 0); err == nil {
			text = string(dat)
		}
		c.texts[sec] = text
	}
	return text
}

// literalAt returns the terminated string at off in text. It matches GetCString's
// 1 MiB limit. Without a NUL it reports false, and the caller falls back to
// GetCString for its errors and its reads across sections.
func literalAt(text string, off uint64) (string, bool) {
	if off >= uint64(len(text)) {
		return "", false
	}
	tail := text[off:]
	if len(tail) > 1<<20 {
		tail = tail[:1<<20]
	}
	s, _, ok := strings.Cut(tail, "\x00")
	return s, ok
}

// GetObjCIntObj parses the __objc_intobj section and returns a map of
func (f *Reader) GetObjCIntegerObjects() (map[uint64]*objc.IntObj, error) {
	if sec := f.Section("__TEXT", "__objc_intobj"); sec != nil {
		dat, err := f.readSection(sec)
		if err != nil {
			return nil, err
		}

		intObjs := make([]objc.IntObj, int(sec.Size)/binary.Size(objc.IntObj{}))
		if err := binary.Read(bytes.NewReader(dat), f.ByteOrder(), &intObjs); err != nil {
			return nil, fmt.Errorf("failed to read %T structs: %v", intObjs, err)
		}

		intObjMap := make(map[uint64]*objc.IntObj)
		for idx := range intObjs {
			intObjMap[sec.Addr+uint64(idx*binary.Size(objc.IntObj{}))] = &intObjs[idx]
		}

		return intObjMap, nil
	}

	return nil, fmt.Errorf("macho does not contain __objc_intobj section: %w", ErrObjcSectionNotFound)
}

// GetObjCStubs returns the Objective-C stubs
func (f *Reader) GetObjCStubs(
	parse func(uint64, []byte) (map[uint64]*objc.Stub, error),
) (map[uint64]*objc.Stub, error) {
	if sec := f.Section("__TEXT", "__objc_stubs"); sec != nil {
		dat, err := f.readSection(sec)
		if err != nil {
			return nil, err
		}
		return parse(sec.Addr, dat)
	}

	return nil, fmt.Errorf("macho does not contain __objc_stubs section: %w", ErrObjcSectionNotFound)
}
