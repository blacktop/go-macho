package macho

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/blacktop/go-macho/internal/saferio"
	swiftpkg "github.com/blacktop/go-macho/pkg/swift"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/swift"
)

const sizeOfInt32 = 4
const sizeOfInt64 = 8

var ErrSwiftSectionError = fmt.Errorf("missing swift section")
var errSwiftUnsupportedSymbolicReference = errors.New("unsupported swift symbolic reference")
var errSwiftSymbolicControlDataDecode = errors.New("swift symbolic control-data decode failed")

// HasSwift checks if the MachO has swift info
func (f *File) HasSwift() bool {
	if info, err := f.GetObjCImageInfo(); err == nil {
		if info != nil && info.HasSwift() {
			return true
		}
	}
	for _, sec := range f.Sections {
		switch sec.Name {
		case "__swift5_types", "__swift5_types2", "__swift5_builtin", "__swift5_fieldmd", "__swift5_assocty", "__swift5_protos", "__swift5_proto", "__swift5_reflstr", "__swift5_capture", "__swift5_typeref", "__swift5_mpenum", "__constg_swiftt", "__swift5_replace", "__swift5_replac2", "__swift5_acfuncs":
			return true
		}
	}
	return false
}

// GetSwiftTOC returns a table of contents of the Swift objects in the MachO
func (f *File) GetSwiftTOC() swift.TOC {
	var toc swift.TOC
	for _, sec := range f.Sections {
		switch sec.Name {
		case "__swift5_builtin":
			toc.Builtins = int(sec.Size) / binary.Size(swift.BuiltinTypeDescriptor{})
		// case "__swift5_fieldmd":
		// 	toc.Fields = sec.Size / f.pointerSize()
		case "__swift5_types":
			toc.Types += int(sec.Size / sizeOfInt32)
		case "__swift5_types2":
			toc.Types += int(sec.Size / sizeOfInt32)
		// case "__swift5_assocty":
		// 	toc.AssociatedTypes = sec.Size / f.pointerSize()
		case "__swift5_protos":
			toc.Protocols = int(sec.Size / sizeOfInt32)
		case "__swift5_proto":
			toc.ProtocolConformances = int(sec.Size / sizeOfInt32)
		}
	}
	return toc
}

// swiftSection returns a __TEXT section and its data.
func (f *File) swiftSection(name string) (*types.Section, []byte, error) {
	sec := f.Section("__TEXT", name)
	if sec == nil {
		return nil, nil, fmt.Errorf("MachO has no '%s' section: %w", name, ErrSwiftSectionError)
	}
	dat, err := f.swiftSectionData(sec)
	return sec, dat, err
}

func (f *File) swiftSectionData(sec *types.Section) ([]byte, error) {
	dat, err := f.readAddrRange(sec.Addr, sec.Size)
	if err != nil {
		return nil, fmt.Errorf("failed to read %#x bytes of %s.%s data: %w",
			sec.Size, sec.Seg, sec.Name, err)
	}
	return dat, nil
}

// swiftRelativePointers decodes section data that is a list of relative pointers.
func (f *File) swiftRelativePointers(
	sec *types.Section, dat []byte,
) []swift.RelativeIndirectablePointer {
	pointers := make([]swift.RelativeIndirectablePointer, len(dat)/sizeOfInt32)
	for i := range pointers {
		pointers[i].Address = sec.Addr + uint64(i)*sizeOfInt32
		pointers[i].RelOff = int32(f.ByteOrder.Uint32(dat[i*sizeOfInt32:]))
	}
	return pointers
}

// swiftCursor reads the parts of a descriptor, which follow each other.
type swiftCursor struct {
	io.ReadSeeker
	start uint64 // the address of offset 0 in the reader
}

// newSwiftCursor returns a cursor for a reader that is now at addr.
func newSwiftCursor(r io.ReadSeeker, addr uint64) swiftCursor {
	pos, _ := r.Seek(0, io.SeekCurrent)
	return swiftCursor{r, addr - uint64(pos)}
}

func (c swiftCursor) addr() uint64 {
	pos, _ := c.Seek(0, io.SeekCurrent)
	return c.start + uint64(pos)
}

// read reads the next part.
func (c swiftCursor) read(part interface{ Read(io.Reader, uint64) error }) error {
	return part.Read(c, c.addr())
}

// checkRecords checks that count records can fit what is left of the reader.
func (c swiftCursor) checkRecords(count uint32) error {
	sized, ok := c.ReadSeeker.(interface{ Size() int64 })
	if !ok {
		return nil
	}
	const minSize = 4 // of any record that has a 32-bit count
	pos, _ := c.Seek(0, io.SeekCurrent)
	left := max(sized.Size()-pos, 0)
	if int64(count) > left/minSize {
		return fmt.Errorf("%d records of at least %d bytes do not fit the %d bytes left",
			count, minSize, left)
	}
	return nil
}

// readSwiftRecords reads count records.
func readSwiftRecords[T any, P interface {
	*T
	Read(io.Reader, uint64) error
}](c swiftCursor, count uint32) ([]T, error) {
	if err := c.checkRecords(count); err != nil {
		return nil, err
	}
	records := make([]T, 0, saferio.SliceCap[T](uint64(count)))
	for i := uint32(0); i < count; i++ {
		var record T
		if err := c.read(P(&record)); err != nil {
			return nil, fmt.Errorf("record %d of %d: %w", i, count, err)
		}
		records = append(records, record)
	}
	return records, nil
}

// GetSwiftEntry parses the __TEXT.__swift5_entry section
func (f *File) GetSwiftEntry() (uint64, error) {
	sec, dat, err := f.swiftSection("__swift5_entry")
	if err != nil {
		return 0, err
	}

	var swiftEntry int32
	if err := binary.Read(bytes.NewReader(dat), f.ByteOrder, &swiftEntry); err != nil {
		return 0, fmt.Errorf("failed to read __swift5_entry data: %v", err)
	}

	return sec.Addr + uint64(swiftEntry), nil
}

// GetSwiftBuiltinTypes parses all the built-in types in the __TEXT.__swift5_builtin section
func (f *File) GetSwiftBuiltinTypes() (builtins []swift.BuiltinType, err error) {
	sec, dat, err := f.swiftSection("__swift5_builtin")
	if err != nil {
		return nil, err
	}

	c := newSwiftCursor(bytes.NewReader(dat), sec.Addr)

	for {
		addr := c.addr()

		var bi swift.BuiltinType
		err := c.read(&bi.BuiltinTypeDescriptor)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf(
				"failed to read swift builtin type descriptor at address %#x: %w", addr, err)
		}

		bi.Name, err = f.makeSymbolicMangledNameStringRef(bi.TypeName.GetAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to read swift builtin type name at address %#x: %w",
				bi.TypeName.GetAddress(), err)
		}

		builtins = append(builtins, bi)
	}

	return builtins, nil
}

// GetSwiftReflectionStrings parses all the reflection strings in the __TEXT.__swift5_reflstr section
func (f *File) GetSwiftReflectionStrings() (map[uint64]string, error) {
	sec, dat, err := f.swiftSection("__swift5_reflstr")
	if err != nil {
		return nil, err
	}

	reflStrings := make(map[uint64]string)
	addr := sec.Addr
	for {
		s, rest, ok := bytes.Cut(dat, []byte{0})
		if !ok {
			return reflStrings, nil
		}
		if len(s) > 0 {
			reflStrings[addr] = string(s)
		}
		addr += uint64(len(s)) + 1
		dat = rest
	}
}

// GetSwiftFields parses all the fields in the __TEXT.__swift5_fields section
func (f *File) GetSwiftFields() (fields []swift.Field, err error) {
	sec, dat, err := f.swiftSection("__swift5_fieldmd")
	if err != nil {
		return nil, err
	}

	c := newSwiftCursor(bytes.NewReader(dat), sec.Addr)

	// read field descriptors
	for {
		addr := c.addr()

		field, err := f.readField(c.ReadSeeker, addr)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("failed to read swift field at address %#x: %w", addr, err)
		}

		fields = append(fields, *field)
	}

	return fields, nil
}

func (f *File) readField(r io.ReadSeeker, addr uint64) (field *swift.Field, err error) {
	c := newSwiftCursor(r, addr)

	field = &swift.Field{Address: addr}

	if err := c.read(&field.FieldDescriptor); err != nil {
		return nil, fmt.Errorf("failed to read swift field descriptor string: %w", err)
	}

	field.Records, err = readSwiftRecords[swift.FieldRecord](c, field.NumFields)
	if err != nil {
		return nil, fmt.Errorf("failed to read swift FieldRecordDescriptor: %v", err)
	}

	if field.MangledTypeNameOffset.IsSet() {
		field.Type, err = f.makeSymbolicMangledNameStringRef(field.MangledTypeNameOffset.GetAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to read swift field mangled type name: %w", err)
		}
	}

	if field.SuperclassOffset.IsSet() {
		field.SuperClass, err = f.makeSymbolicMangledNameStringRef(field.SuperclassOffset.GetAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to read swift field super class mangled name: %w", err)
		}
	}

	if err := f.resolveFieldRecords(field.Records); err != nil {
		return nil, err
	}

	f.swift[field.Address] = field // cache field

	return field, nil
}

func (f *File) resolveFieldRecords(records []swift.FieldRecord) (err error) {
	for idx, rec := range records {
		records[idx].Name, err = f.GetCString(rec.FieldNameOffset.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to read swift field record name cstring: %w", err)
		}

		if rec.MangledTypeNameOffset.IsSet() {
			records[idx].MangledType, err = f.makeSymbolicMangledNameStringRef(
				rec.MangledTypeNameOffset.GetAddress())
			if err != nil {
				return fmt.Errorf("failed to read swift field record mangled type name; %w", err)
			}
		}
	}
	return nil
}

// GetSwiftAssociatedTypes parses all the associated types in the __TEXT.__swift5_assocty section
func (f *File) GetSwiftAssociatedTypes() (asstypes []swift.AssociatedType, err error) {
	sec, dat, err := f.swiftSection("__swift5_assocty")
	if err != nil {
		return nil, err
	}

	c := newSwiftCursor(bytes.NewReader(dat), sec.Addr)

	for {
		atyp := swift.AssociatedType{Address: c.addr()}

		if err := c.read(&atyp.AssociatedTypeDescriptor); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("failed to read swift AssociatedTypeDescriptor: %w", err)
		}

		atyp.TypeRecords, err = readSwiftRecords[swift.ATRecordType](c, atyp.NumAssociatedTypes)
		if err != nil {
			return nil, fmt.Errorf("failed to read AssociatedTypeRecord: %w", err)
		}

		if err := f.resolveAssociatedType(&atyp); err != nil {
			return nil, err
		}

		asstypes = append(asstypes, atyp)
	}

	return asstypes, nil
}

func (f *File) resolveAssociatedType(atyp *swift.AssociatedType) (err error) {
	atyp.ConformingTypeName, err = f.makeSymbolicMangledNameStringRef(
		atyp.ConformingTypeNameOffset.GetAddress())
	if err != nil {
		return fmt.Errorf("failed to read conforming type for associated type at addr %#x: %v",
			atyp.ConformingTypeNameOffset.GetAddress(), err)
	}

	atyp.ProtocolTypeName, err = f.makeSymbolicMangledNameStringRef(
		atyp.ProtocolTypeNameOffset.GetAddress())
	if err != nil {
		return fmt.Errorf("failed to read swift assocated type protocol type name at addr %#x: %v",
			atyp.ProtocolTypeNameOffset.GetAddress(), err)
	}

	for idx, rec := range atyp.TypeRecords {
		atyp.TypeRecords[idx].Name, err = f.GetCString(rec.NameOffset.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to read associated type record name: %w", err)
		}
		atyp.TypeRecords[idx].SubstitutedTypeName, err = f.makeSymbolicMangledNameStringRef(
			rec.SubstitutedTypeNameOffset.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to read associated type substituted type name: %w", err)
		}
	}
	return nil
}

// GetSwiftProtocols parses all the protocols in the __TEXT.__swift5_protos section
func (f *File) GetSwiftProtocols() (protos []swift.Protocol, err error) {
	sec, dat, err := f.swiftSection("__swift5_protos")
	if err != nil {
		return nil, err
	}

	for _, relOff := range f.swiftRelativePointers(sec, dat) {
		addr, err := relOff.GetAddress(f.GetPointerAtAddress)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to get swift protocol address from relative indirectable pointer: %v", err)
		}

		proto, err := f.protocolAtAddress(addr)
		if err != nil {
			return nil, err
		}
		if proto != nil {
			protos = append(protos, *proto)
		}
	}

	return protos, nil
}

// protocolAtAddress returns the protocol at addr, or nil if something else was
// already read there.
func (f *File) protocolAtAddress(addr uint64) (*swift.Protocol, error) {
	if cached, ok := f.swift[addr]; ok {
		if typ, ok := cached.(*swift.Type); ok && typ.Kind == swift.CDKindProtocol {
			proto := typ.Type.(swift.Protocol)
			return &proto, nil
		}
		return nil, nil
	}
	r, err := f.swiftReader(addr)
	if err != nil {
		return nil, fmt.Errorf("failed to read swift protocol: %w", err)
	}
	proto, err := f.parseProtocol(r, &swift.Type{Address: addr})
	if err != nil {
		return nil, fmt.Errorf("failed to read swift protocol at address %#x: %w", addr, err)
	}
	return proto, nil
}

// GetSwiftProtocolConformances parses all the protocol conformances in the __TEXT.__swift5_proto section
func (f *File) GetSwiftProtocolConformances() (protoConfDescs []swift.ConformanceDescriptor, err error) {
	sec, dat, err := f.swiftSection("__swift5_proto")
	if err != nil {
		return nil, err
	}

	for _, relOff := range f.swiftRelativePointers(sec, dat) {
		addr, err := relOff.GetAddress(f.GetPointerAtAddress)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to get swift protocol conformance address "+
					"from relative indirectable pointer: %v", err)
		}

		if err := f.cr.SeekToAddr(addr); err != nil {
			return nil, fmt.Errorf("failed to seek to swift protocol conformance address %#x: %v",
				addr, err)
		}

		pcd, err := f.readProtocolConformance(f.cr, addr)
		if err != nil {
			return nil, fmt.Errorf("failed to read swift protocol conformance at address %#x: %w",
				addr, err)
		}
		protoConfDescs = append(protoConfDescs, *pcd)
	}

	return protoConfDescs, nil
}

// GetSwiftClosures parses all the closure context objects in the __TEXT.__swift5_capture section
func (f *File) GetSwiftClosures() (closures []swift.Capture, err error) {
	sec, dat, err := f.swiftSection("__swift5_capture")
	if err != nil {
		return nil, err
	}

	c := newSwiftCursor(bytes.NewReader(dat), sec.Addr)

	for {
		capture := swift.Capture{Address: c.addr()}

		if err := binary.Read(c, f.ByteOrder, &capture.CaptureDescriptor); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("failed to read swift %T: %w", capture.CaptureDescriptor, err)
		}

		if err := f.readCaptureTypes(c, &capture); err != nil {
			return nil, err
		}
		if err := f.readMetadataSources(c, &capture); err != nil {
			return nil, err
		}

		// TODO: read the NumBindings NecessaryBindings

		closures = append(closures, capture)
	}

	return closures, nil
}

func (f *File) readCaptureTypes(c swiftCursor, capture *swift.Capture) (err error) {
	if capture.NumCaptureTypes == 0 {
		return nil
	}
	capture.CaptureTypes, err = readSwiftRecords[swift.CaptureType](c, capture.NumCaptureTypes)
	if err != nil {
		return fmt.Errorf("failed to read swift %T: %v", swift.CaptureTypeRecord{}, err)
	}
	for idx, ctype := range capture.CaptureTypes {
		capture.CaptureTypes[idx].TypeName, err = f.makeSymbolicMangledNameStringRef(
			ctype.MangledTypeName.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to read mangled type name at address %#x: %v",
				ctype.MangledTypeName.GetAddress(), err)
		}
	}
	return nil
}

func (f *File) readMetadataSources(c swiftCursor, capture *swift.Capture) (err error) {
	if capture.NumMetadataSources == 0 {
		return nil
	}
	capture.MetadataSources, err = readSwiftRecords[swift.MetadataSource](
		c, capture.NumMetadataSources)
	if err != nil {
		return fmt.Errorf("failed to read swift %T: %v", swift.MetadataSourceRecord{}, err)
	}
	for idx, msrc := range capture.MetadataSources {
		source := &capture.MetadataSources[idx]
		source.MangledType, err = f.makeSymbolicMangledNameStringRef(
			msrc.MangledTypeNameOff.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to read mangled type name at address %#x: %v",
				msrc.MangledTypeNameOff.GetAddress(), err)
		}
		source.MangledMetadataSource, err = f.makeSymbolicMangledNameStringRef(
			msrc.MangledMetadataSourceOff.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to read mangled metadata source at address %#x: %v",
				msrc.MangledMetadataSourceOff.GetAddress(), err)
		}
	}
	return nil
}

// GetSwiftDynamicReplacementInfo parses the __TEXT.__swift5_replace section
func (f *File) GetSwiftDynamicReplacementInfo() (*swift.AutomaticDynamicReplacements, error) {
	sec, dat, err := f.swiftSection("__swift5_replace")
	if err != nil {
		return nil, err
	}

	var rep swift.AutomaticDynamicReplacements
	if err := binary.Read(bytes.NewReader(dat), f.ByteOrder, &rep); err != nil {
		return nil, fmt.Errorf("failed to read %T: %v", rep, err)
	}

	off, err := f.vma.GetOffset(sec.Addr)
	if err != nil {
		return nil, fmt.Errorf("failed to convert vmaddr: %v", err)
	}
	f.cr.Seek(int64(off)+int64(sizeOfInt32*2)+int64(rep.ReplacementScope), io.SeekStart)

	var rscope swift.DynamicReplacementScope
	if err := binary.Read(f.cr, f.ByteOrder, &rscope); err != nil {
		return nil, fmt.Errorf("failed to read %T: %v", rscope, err)
	}

	return &rep, nil
}

// GetSwiftDynamicReplacementInfoForOpaqueTypes parses the __TEXT.__swift5_replac2 section
func (f *File) GetSwiftDynamicReplacementInfoForOpaqueTypes() (*swift.AutomaticDynamicReplacementsSome, error) {
	sec, dat, err := f.swiftSection("__swift5_replac2")
	if err != nil {
		return nil, err
	}

	r := bytes.NewReader(dat)
	var rep2 swift.AutomaticDynamicReplacementsSome
	if err := binary.Read(r, f.ByteOrder, &rep2.Flags); err != nil {
		return nil, fmt.Errorf("failed to read %T: %v", rep2.Flags, err)
	}
	if err := binary.Read(r, f.ByteOrder, &rep2.NumReplacements); err != nil {
		return nil, fmt.Errorf("failed to read %T: %v", rep2.NumReplacements, err)
	}
	size := uint64(binary.Size(swift.DynamicReplacementSomeDescriptor{}))
	if uint64(rep2.NumReplacements)*size > uint64(r.Len()) {
		return nil, fmt.Errorf("%s.%s declares %d replacements but has only %d bytes for them",
			sec.Seg, sec.Name, rep2.NumReplacements, r.Len())
	}
	rep2.Replacements = make([]swift.DynamicReplacementSomeDescriptor, rep2.NumReplacements)
	if err := binary.Read(r, f.ByteOrder, &rep2.Replacements); err != nil {
		return nil, fmt.Errorf("failed to read %T: %v", rep2.Replacements, err)
	}

	return &rep2, nil
}

// GetSwiftAccessibleFunctions parses the __TEXT.__swift5_acfuncs section
func (f *File) GetSwiftAccessibleFunctions() (funcs []swift.AccessibleFunction, err error) {
	sec, dat, err := f.swiftSection("__swift5_acfuncs")
	if err != nil {
		return nil, err
	}

	c := newSwiftCursor(bytes.NewReader(dat), sec.Addr)

	for {
		var afr swift.TargetAccessibleFunctionRecord
		if err := c.read(&afr); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("failed to read swift %T: %w", afr, err)
		}

		funcs = append(funcs, swift.AccessibleFunction{
			Name:               f.accessibleFunctionName(&afr),
			FunctionType:       f.accessibleFunctionType(&afr),
			FunctionAddress:    afr.Function.GetAddress(),
			GenericEnvironment: afr.GenericEnvironment.GetAddress(),
			Flags:              afr.Flags,
		})
	}

	return funcs, nil
}

func (f *File) accessibleFunctionName(afr *swift.TargetAccessibleFunctionRecord) string {
	if !afr.Name.IsSet() {
		return ""
	}
	s, err := f.GetCString(afr.Name.GetAddress())
	if err != nil {
		return fmt.Sprintf("(name %#x)", afr.Name.GetAddress())
	}
	return f.demangleSwiftString(s)
}

func (f *File) accessibleFunctionType(afr *swift.TargetAccessibleFunctionRecord) string {
	if !afr.FunctionType.IsSet() {
		return ""
	}
	addr := afr.FunctionType.GetAddress()
	if s, err := f.makeSymbolicMangledNameStringRef(addr); err == nil {
		return f.demangleSwiftString(s)
	}
	if raw, err := f.GetCString(addr); err == nil {
		return f.demangleSwiftString(raw)
	}
	return fmt.Sprintf("(type %#x)", addr)
}

// GetSwiftTypeRefs parses all the type references in the __TEXT.__swift5_typeref section.
func (f *File) GetSwiftTypeRefs() (trefs map[uint64]string, err error) {
	trefs = make(map[uint64]string)

	if sec := f.Section("__TEXT", "__swift5_typeref"); sec != nil {
		addr := sec.Addr
		remaining := sec.Size

		for remaining > 0 {
			recordSize, hasData, err := f.swiftTypeRefRecordSize(addr, remaining)
			if err != nil {
				return nil, fmt.Errorf("failed to parse swift typeref record @ %#x: %w", addr, err)
			}
			if recordSize == 0 {
				return nil, fmt.Errorf("swift typeref record @ %#x has zero size", addr)
			}

			if hasData {
				typ, err := f.makeSymbolicMangledNameStringRef(addr)
				if err != nil {
					if errors.Is(err, errSwiftSymbolicControlDataDecode) {
						return nil, fmt.Errorf("failed to read swift typeref @ %#x: %w", addr, err)
					}
					if fallback, fbErr := f.swiftSymbolicName(addr); fbErr == nil {
						typ = fallback
					} else if cstr, cErr := f.GetCString(addr); cErr == nil {
						typ = cstr
					} else {
						typ = fmt.Sprintf("(typeref %#x)", addr)
					}
				}
				trefs[addr] = typ
			}

			addr += recordSize
			remaining -= recordSize
		}

		return trefs, nil
	}

	return nil, fmt.Errorf("MachO has no '__swift5_typeref' section: %w", ErrSwiftSectionError)
}

func (f *File) swiftTypeRefRecordSize(addr, maxSize uint64) (uint64, bool, error) {
	if maxSize == 0 {
		return 0, false, io.EOF
	}

	if err := f.cr.SeekToAddr(addr); err != nil {
		return 0, false, fmt.Errorf("failed to seek to swift typeref record @ %#x: %w", addr, err)
	}

	var size uint64
	var hasData bool
	b := make([]byte, 1)

	for size < maxSize {
		if _, err := f.cr.Read(b); err != nil {
			return 0, false, fmt.Errorf("failed to read swift typeref record @ %#x: %w", addr+size, err)
		}
		size++

		switch {
		case b[0] == 0xff:
			continue
		case b[0] == 0:
			return size, hasData, nil
		case b[0] >= 0x01 && b[0] <= 0x17:
			hasData = true
			payloadSize := uint64(binary.Size(int32(0)))
			if size+payloadSize > maxSize {
				return 0, false, fmt.Errorf("truncated relative symbolic reference payload")
			}
			if _, err := io.CopyN(io.Discard, f.cr, int64(payloadSize)); err != nil {
				return 0, false, fmt.Errorf("failed to skip relative symbolic reference payload: %w", err)
			}
			size += payloadSize
		case b[0] >= 0x18 && b[0] <= 0x1f:
			hasData = true
			// Keep payload width aligned with makeSymbolicMangledNameStringRef.
			payloadSize := uint64(binary.Size(uint64(0)))
			if size+payloadSize > maxSize {
				return 0, false, fmt.Errorf("truncated absolute symbolic reference payload")
			}
			if _, err := io.CopyN(io.Discard, f.cr, int64(payloadSize)); err != nil {
				return 0, false, fmt.Errorf("failed to skip absolute symbolic reference payload: %w", err)
			}
			size += payloadSize
		default:
			hasData = true
		}
	}

	return 0, false, fmt.Errorf("unterminated swift typeref record")
}

// GetSwiftMultiPayloadEnums TODO: finish me
func (f *File) GetSwiftMultiPayloadEnums() (mpenums []swift.MultiPayloadEnum, err error) {
	sec, dat, err := f.swiftSection("__swift5_mpenum")
	if err != nil {
		return nil, err
	}

	r := bytes.NewReader(dat)

	for {
		addr := sec.Addr + uint64(len(dat)-r.Len())

		var mpenum swift.MultiPayloadEnumDescriptor
		if err := binary.Read(r, f.ByteOrder, &mpenum.TypeName); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("failed to read %T: %w", mpenum, err)
		}

		mpenum.Contents, err = f.readMultiPayloadEnumContents(r)
		if err != nil {
			return nil, err
		}

		// TODO: understand and use the large bit-mask

		nameAddr := addr + uint64(mpenum.TypeName)
		name, err := f.makeSymbolicMangledNameStringRef(nameAddr)
		if err != nil {
			return nil, fmt.Errorf("failed to read mangled type name @ %#x: %v", nameAddr, err)
		}

		mpenums = append(mpenums, swift.MultiPayloadEnum{
			Address:  addr,
			Type:     name,
			Contents: mpenum.Contents,
		})
	}

	return mpenums, nil
}

// readMultiPayloadEnumContents reads the words of a descriptor after its type
// name. The first one has their number, and the second one describes the spare
// bits mask if there is one.
func (f *File) readMultiPayloadEnumContents(r *bytes.Reader) ([]uint32, error) {
	var sizeFlags swift.MultiPayloadEnumSizeAndFlags
	if err := binary.Read(r, f.ByteOrder, &sizeFlags); err != nil {
		return nil, fmt.Errorf("failed to read %T: %w", sizeFlags, err)
	}
	var psbmask swift.MultiPayloadEnumPayloadSpareBitMaskByteCount
	if sizeFlags.UsesPayloadSpareBits() && r.Len() < binary.Size(psbmask) {
		return nil, fmt.Errorf("failed to read %T: %w", psbmask, io.ErrUnexpectedEOF)
	}
	r.Seek(-int64(binary.Size(sizeFlags)), io.SeekCurrent) // rewind

	if size := uint64(sizeFlags.Size()) * sizeOfInt32; size > uint64(r.Len()) {
		return nil, fmt.Errorf("failed to read mpenum contents: "+
			"%d words take %d bytes but the section has %d left", sizeFlags.Size(), size, r.Len())
	}
	contents := make([]uint32, sizeFlags.Size())
	if err := binary.Read(r, f.ByteOrder, &contents); err != nil {
		return nil, fmt.Errorf("failed to read mpenum contents: %w", err)
	}
	return contents, nil
}

// GetSwiftColocateTypeDescriptors parses all the colocated type descriptors in the __TEXT.__constg_swiftt section
func (f *File) GetSwiftColocateTypeDescriptors() ([]swift.Type, error) {
	sec, dat, err := f.swiftSection("__constg_swiftt")
	if err != nil {
		return nil, err
	}

	var typs []swift.Type
	r := bytes.NewReader(dat)

	for r.Len() > 0 {
		before := r.Len()
		addr := sec.Addr + uint64(len(dat)-before)

		typ, err := f.readType(r, addr)
		if err != nil {
			return nil, fmt.Errorf("failed to read swift colocate type at address %#x: %w",
				addr, err)
		}

		typs = append(typs, *typ)
		end, _ := r.Seek(0, io.SeekCurrent)
		if r.Len() >= before || end > int64(len(dat)) {
			return nil, fmt.Errorf("invalid swift colocated type size at %#x", typ.Address)
		}
		padding := min(int64(-(sec.Addr+uint64(end))&3), int64(r.Len()))
		if _, err := r.Seek(padding, io.SeekCurrent); err != nil {
			return nil, err
		}
	}

	return typs, nil
}

// GetSwiftColocateMetadata parses all the colocated metadata in the __TEXT.__textg_swiftm section
func (f *File) GetSwiftColocateMetadata() ([]swift.ConformanceDescriptor, error) {
	if sec := f.Section("__TEXT", "__textg_swiftm"); sec != nil {
		// No example of this section has been found in the wild.
		return nil, fmt.Errorf("parsing %s.%s at %#x is not implemented: %w",
			sec.Seg, sec.Name, sec.Addr, errors.ErrUnsupported)
	}
	return nil, fmt.Errorf("MachO has no '__textg_swiftm' section: %w", ErrSwiftSectionError)
}

// GetSwiftTypes parses all the swift in the __TEXT.__swift5_types section
func (f *File) GetSwiftTypes() (typs []swift.Type, err error) {
	for _, sec := range f.Sections {
		if sec.Seg != "__TEXT" || (sec.Name != "__swift5_types" && sec.Name != "__swift5_types2") {
			continue
		}
		typs, err = f.appendSwiftTypes(typs, sec)
		if err != nil {
			return nil, err
		}
	}

	if len(typs) > 0 {
		return typs, nil
	}

	return nil, fmt.Errorf("MachO has no '__swift5_types' or '__swift5_types2' sections: %w", ErrSwiftSectionError)
}

// appendSwiftTypes appends the types that a section lists.
func (f *File) appendSwiftTypes(typs []swift.Type, sec *types.Section) ([]swift.Type, error) {
	dat, err := f.swiftSectionData(sec)
	if err != nil {
		return nil, err
	}
	for _, relOff := range f.swiftRelativePointers(sec, dat) {
		typ, err := f.typeAtPointer(relOff)
		if err != nil {
			return nil, err
		}
		if typ != nil {
			typs = append(typs, *typ)
		}
	}
	return typs, nil
}

// typeAtPointer returns the type that a relative pointer refers to, or nil if
// something else was already read at its address.
func (f *File) typeAtPointer(relOff swift.RelativeIndirectablePointer) (*swift.Type, error) {
	addr, err := relOff.GetAddress(f.GetPointerAtAddress)
	if err != nil {
		return nil, fmt.Errorf("failed to get type address from relative indirectable pointer: %v",
			err)
	}
	if cached, ok := f.swift[addr]; ok {
		typ, _ := cached.(*swift.Type)
		return typ, nil
	}
	typ, err := f.readTypeAtAddress(addr)
	if err != nil {
		return nil, fmt.Errorf("failed to read type at address %#x: %v", addr, err)
	}
	return typ, nil
}

// readTypeAtAddress reads a type descriptor through its own cursor. Name, parent
// and field resolution seek f.cr, so sharing that cursor would corrupt the inline
// descriptor reads, the recorded Size, and any trailing fields.
func (f *File) readTypeAtAddress(addr uint64) (*swift.Type, error) {
	r, err := f.swiftReader(addr)
	if err != nil {
		return nil, err
	}
	return f.readType(r, addr)
}

// swiftReader returns a reader, independent of f.cr, of the data from addr to
// the end of its segment. An address in another image of a shared cache has no
// segment here, so there only the cache ends the data.
func (f *File) swiftReader(addr uint64) (*io.SectionReader, error) {
	limit := f.fileDataSize(addr, 1<<63-1)
	if seg := f.segmentForFileAddress(addr); seg != nil {
		limit = min(limit, seg.Memsz-(addr-seg.Addr))
	}
	if limit == 0 {
		return nil, fmt.Errorf("no file data for swift descriptor at address %#x", addr)
	}
	return io.NewSectionReader(swiftTypeAddressReader{f.cr, addr}, 0, int64(limit)), nil
}

// swiftTypeAddressReader keeps cache-file selection tied to the VM address.
type swiftTypeAddressReader struct {
	reader types.MachoReader
	base   uint64
}

func (r swiftTypeAddressReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || uint64(off) > ^uint64(0)-r.base {
		return 0, io.EOF
	}
	return r.reader.ReadAtAddr(p, r.base+uint64(off))
}

// readType parses the descriptor at the reader's current position. The reader
// must be independent of f.cr; the colocated section buffer and the address
// reader built by readTypeAtAddress both are.
func (f *File) readType(r io.ReadSeeker, addr uint64) (*swift.Type, error) {
	var desc swift.TargetContextDescriptor
	if err := desc.Read(r, addr); err != nil {
		return nil, fmt.Errorf("failed to read swift type context descriptor: %w", err)
	}
	if _, err := r.Seek(-desc.Size(), io.SeekCurrent); err != nil {
		return nil, fmt.Errorf("failed to rewind swift type descriptor: %w", err)
	}
	if desc.Flags.HasInvertibleProtocols() {
		switch desc.Flags.Kind() {
		case swift.CDKindClass, swift.CDKindStruct, swift.CDKindEnum, swift.CDKindOpaqueType:
		default:
			return nil, fmt.Errorf("inverted protocols on unsupported type kind %s", desc.Flags.Kind())
		}
	}
	typ := &swift.Type{Address: addr, Kind: desc.Flags.Kind()}
	if err := f.parseType(r, typ, desc.Flags); err != nil {
		return nil, err
	}
	if desc.Flags.HasInvertibleProtocols() {
		if err := f.readInvertedProtocols(r, typ); err != nil {
			return nil, err
		}
	}
	f.swift[typ.Address] = typ
	return typ, nil
}

func (f *File) parseType(
	r io.ReadSeeker, typ *swift.Type, flags swift.ContextDescriptorFlags,
) error {
	var err error
	switch flags.Kind() {
	case swift.CDKindModule:
		err = f.parseModule(r, typ)
	case swift.CDKindExtension:
		err = f.parseExtension(r, typ)
	case swift.CDKindAnonymous:
		err = f.parseAnonymous(r, typ)
	case swift.CDKindProtocol:
		_, err = f.parseProtocol(r, typ)
	case swift.CDKindOpaqueType:
		err = f.parseOpaqueType(r, typ)
	case swift.CDKindClass:
		err = f.parseClassDescriptor(r, typ)
	case swift.CDKindStruct:
		err = f.parseStructDescriptor(r, typ)
	case swift.CDKindEnum:
		err = f.parseEnumDescriptor(r, typ)
	default:
		return fmt.Errorf("unknown swift type kind: %v flags(%s)", flags.Kind(), flags)
	}
	if err != nil {
		return fmt.Errorf("failed to read type kind %s flags(%s): %w", typ.Kind, flags, err)
	}
	return nil
}

func (f *File) readInvertedProtocols(r io.Reader, typ *swift.Type) error {
	var flags swift.GenericContextDescriptorFlags
	switch value := typ.Type.(type) {
	case swift.Class:
		if value.GenericContext != nil {
			flags = value.GenericContext.Base.Flags
		}
	case swift.Struct:
		if value.GenericContext != nil {
			flags = value.GenericContext.Base.Flags
		}
	case swift.Enum:
		if value.GenericContext != nil {
			flags = value.GenericContext.Base.Flags
		}
	case swift.OpaqueType:
		if value.GenericContext != nil {
			flags = value.GenericContext.Flags
		}
	}
	if flags&^7 != 0 {
		return fmt.Errorf("unsupported swift generic context flags %#x", flags)
	}
	var protocols swift.InvertibleProtocolSet
	if err := binary.Read(r, f.ByteOrder, &protocols); err != nil {
		return fmt.Errorf("failed to read swift inverted protocols: %w", err)
	}
	typ.InvertedProtocols = &protocols
	typ.Size += int64(binary.Size(protocols))
	return nil
}

// skipSwiftGenericContextTail advances past records that are not yet exposed
// by GenericContext, so subsequent type-descriptor fields retain their layout.
func (f *File) skipSwiftGenericContextTail(
	r io.Reader, flags swift.GenericContextDescriptorFlags, numParams uint16,
) error {
	if flags&2 != 0 {
		if err := f.skipSwiftConditionalProtocols(r); err != nil {
			return fmt.Errorf("failed to read conditional inverted protocols: %w", err)
		}
	}
	if flags&4 != 0 {
		var count uint32
		if err := binary.Read(r, f.ByteOrder, &count); err != nil {
			return fmt.Errorf("failed to read generic value count: %w", err)
		}
		if count > uint32(numParams) {
			return fmt.Errorf("generic value count %d exceeds parameter count %d", count, numParams)
		}
		if _, err := io.CopyN(io.Discard, r, int64(count)*4); err != nil {
			return fmt.Errorf("failed to read generic value descriptors: %w", err)
		}
	}
	return nil
}

func (f *File) skipSwiftConditionalProtocols(r io.Reader) error {
	var protocols, total uint16
	if err := binary.Read(r, f.ByteOrder, &protocols); err != nil {
		return err
	}
	count := bits.OnesCount16(protocols)
	for i := 0; i < count; i++ {
		var next uint16
		if err := binary.Read(r, f.ByteOrder, &next); err != nil {
			return err
		}
		if next < total {
			return fmt.Errorf("conditional protocol requirement counts decrease")
		}
		total = next
	}
	// The uint16 set and cumulative counts precede four-byte-aligned
	// generic requirement records, each containing three uint32 fields.
	padding := int64((count+1)&1) * 2
	_, err := io.CopyN(io.Discard, r, padding+int64(total)*12)
	return err
}

/***************
* TYPE PARSERS *
****************/

func (f *File) parseModule(r io.Reader, typ *swift.Type) (err error) {
	var mod swift.TargetModuleContextDescriptor
	if err := mod.Read(r, typ.Address); err != nil {
		return fmt.Errorf("failed to read swift module descriptor: %v", err)
	}

	typ.Name, err = f.GetCString(mod.NameOffset.GetAddress())
	if err != nil {
		return fmt.Errorf("failed to read type name: %v", err)
	}

	if mod.ParentOffset.IsSet() {
		f.cr.SeekToAddr(mod.ParentOffset.GetAddress())
		ctx, err := f.getContextDesc(mod.ParentOffset.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to get parent: %v", err)
		}
		typ.Parent = &swift.Type{
			Address: mod.ParentOffset.GetAddress(),
			Name:    ctx.Name,
			Parent: &swift.Type{
				Name: ctx.Parent,
			},
		}
	}

	typ.Type = mod
	typ.Size = mod.Size()

	return nil
}

func (f *File) parseExtension(r io.ReadSeeker, typ *swift.Type) (err error) {
	off, _ := r.Seek(0, io.SeekCurrent) // save offset

	var ext swift.Extension
	if err := ext.TargetExtensionContextDescriptor.Read(r, typ.Address); err != nil {
		return fmt.Errorf("failed to read swift module descriptor: %v", err)
	}

	if ext.Flags.IsGeneric() {
		ext.GenericContext = &swift.GenericContext{}
		if err := binary.Read(r, f.ByteOrder, &ext.GenericContext.TargetGenericContextDescriptorHeader); err != nil {
			return fmt.Errorf("failed to read generic header: %v", err)
		}
		ext.GenericContext.Parameters = make([]swift.GenericParamDescriptor, ext.GenericContext.NumParams)
		if err := binary.Read(r, f.ByteOrder, &ext.GenericContext.Parameters); err != nil {
			return fmt.Errorf("failed to read generic params: %v", err)
		}
		curr, _ := r.Seek(0, io.SeekCurrent)
		r.Seek(int64(Align(uint64(curr), 4)), io.SeekStart)
		ext.GenericContext.Requirements = make([]swift.TargetGenericRequirementDescriptor, ext.GenericContext.NumRequirements)
		for i := 0; i < int(ext.GenericContext.NumRequirements); i++ {
			curr, _ = r.Seek(0, io.SeekCurrent)
			if err := ext.GenericContext.Requirements[i].Read(r, typ.Address+uint64(curr-off)); err != nil {
				return fmt.Errorf("failed to read generic requirement: %v", err)
			}
		}
		if ext.GenericContext.Flags.HasTypePacks() {
			var hdr swift.GenericPackShapeHeader
			if err := binary.Read(r, f.ByteOrder, &hdr); err != nil {
				return fmt.Errorf("failed to read generic pack shape header: %v", err)
			}
			ext.GenericContext.TypePacks = make([]swift.GenericPackShapeDescriptor, hdr.NumPacks)
			if err := binary.Read(r, f.ByteOrder, &ext.GenericContext.TypePacks); err != nil {
				return fmt.Errorf("failed to read generic pack shape descriptors: %v", err)
			}
		}
		if err := f.skipSwiftGenericContextTail(r,
			ext.GenericContext.Flags, ext.GenericContext.NumParams); err != nil {
			return err
		}
	}

	if ext.ParentOffset.IsSet() {
		f.cr.SeekToAddr(ext.ParentOffset.GetAddress())
		ctx, err := f.getContextDesc(ext.ParentOffset.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to get parent: %v", err)
		}
		typ.Parent = &swift.Type{
			Address: ext.ParentOffset.GetAddress(),
			Name:    ctx.Name,
			Parent: &swift.Type{
				Name: ctx.Parent,
			},
		}
	}

	typ.Name, err = f.makeSymbolicMangledNameStringRef(ext.ExtendedContext.GetAddress())
	if err != nil {
		return fmt.Errorf("failed to read extended context: %v", err)
	}

	curr, _ := r.Seek(0, io.SeekCurrent)
	typ.Size = int64(curr - off)
	typ.Type = &ext

	return nil
}

func (f *File) parseAnonymous(r io.ReadSeeker, typ *swift.Type) (err error) {
	off, _ := r.Seek(0, io.SeekCurrent) // save offset

	var anon swift.Anonymous
	if err := anon.TargetAnonymousContextDescriptor.Read(r, typ.Address); err != nil {
		return fmt.Errorf("failed to read swift anonymous descriptor: %v", err)
	}

	if anon.Flags.IsGeneric() {
		anon.GenericContext = &swift.GenericContext{}
		if err := binary.Read(r, f.ByteOrder, &anon.GenericContext.TargetGenericContextDescriptorHeader); err != nil {
			return fmt.Errorf("failed to read generic header: %v", err)
		}
		anon.GenericContext.Parameters = make([]swift.GenericParamDescriptor, anon.GenericContext.NumParams)
		if err := binary.Read(r, f.ByteOrder, &anon.GenericContext.Parameters); err != nil {
			return fmt.Errorf("failed to read generic params: %v", err)
		}
		curr, _ := r.Seek(0, io.SeekCurrent)
		r.Seek(int64(Align(uint64(curr), 4)), io.SeekStart)
		anon.GenericContext.Requirements = make([]swift.TargetGenericRequirementDescriptor, anon.GenericContext.NumRequirements)
		for i := 0; i < int(anon.GenericContext.NumRequirements); i++ {
			curr, _ = r.Seek(0, io.SeekCurrent)
			if err := anon.GenericContext.Requirements[i].Read(r, typ.Address+uint64(curr-off)); err != nil {
				return fmt.Errorf("failed to read generic requirement: %v", err)
			}
		}
		if anon.GenericContext.Flags.HasTypePacks() {
			var hdr swift.GenericPackShapeHeader
			if err := binary.Read(r, f.ByteOrder, &hdr); err != nil {
				return fmt.Errorf("failed to read generic pack shape header: %v", err)
			}
			anon.GenericContext.TypePacks = make([]swift.GenericPackShapeDescriptor, hdr.NumPacks)
			if err := binary.Read(r, f.ByteOrder, &anon.GenericContext.TypePacks); err != nil {
				return fmt.Errorf("failed to read generic pack shape descriptors: %v", err)
			}
		}
		if err := f.skipSwiftGenericContextTail(r,
			anon.GenericContext.Flags, anon.GenericContext.NumParams); err != nil {
			return err
		}
	}

	if anon.HasMangledName() {
		curr, _ := r.Seek(0, io.SeekCurrent)
		var name swift.TargetMangledContextName
		if err := name.Read(r, typ.Address+uint64(curr-off)); err != nil {
			return fmt.Errorf("failed to read mangled name: %v", err)
		}
		anon.MangledContextName, err = f.GetCString(name.Name.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to read cstring: %v", err)
		}
		typ.Name = anon.MangledContextName
	}

	if anon.ParentOffset.IsSet() {
		f.cr.SeekToAddr(anon.ParentOffset.GetAddress())
		ctx, err := f.getContextDesc(anon.ParentOffset.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to get parent: %v", err)
		}
		typ.Parent = &swift.Type{
			Address: anon.ParentOffset.GetAddress(),
			Name:    ctx.Name,
			Parent: &swift.Type{
				Name: ctx.Parent,
			},
		}
	}

	curr, _ := r.Seek(0, io.SeekCurrent)
	typ.Size = int64(curr - off)
	typ.Type = anon

	return nil
}

func (f *File) parseProtocol(r io.ReadSeeker, typ *swift.Type) (prot *swift.Protocol, err error) {
	c := newSwiftCursor(r, typ.Address)

	prot = &swift.Protocol{Address: typ.Address}

	if err := c.read(&prot.TargetProtocolDescriptor); err != nil {
		return nil, fmt.Errorf("failed to read swift module descriptor: %v", err)
	}
	if err := readProtocolRequirements(c, prot); err != nil {
		return nil, err
	}

	prot.Parent, err = f.resolveParent(typ, prot.ParentOffset)
	if err != nil {
		return nil, err
	}

	prot.Name, err = f.GetCString(prot.NameOffset.GetAddress())
	if err != nil {
		return nil, fmt.Errorf("failed to read cstring: %v", err)
	}
	typ.Name = prot.Name

	if prot.AssociatedTypeNamesOffset.IsSet() {
		prot.AssociatedTypes, err = f.getAssociatedTypes(prot.AssociatedTypeNamesOffset.GetAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to get associated types: %v", err)
		}
	}

	if err := f.resolveSignatureRequirements(prot.SignatureRequirements); err != nil {
		return nil, err
	}

	typ.Size = int64(c.addr() - typ.Address)
	typ.Type = *prot

	return prot, nil
}

func readProtocolRequirements(c swiftCursor, prot *swift.Protocol) (err error) {
	if prot.NumRequirementsInSignature > 0 {
		prot.SignatureRequirements, err = readSwiftRecords[swift.TargetGenericRequirement](
			c, prot.NumRequirementsInSignature)
		if err != nil {
			return fmt.Errorf("failed to read protocols signature requirements : %v", err)
		}
	}
	if prot.NumRequirements > 0 {
		prot.Requirements, err = readSwiftRecords[swift.TargetProtocolRequirement](
			c, prot.NumRequirements)
		if err != nil {
			return fmt.Errorf("failed to read protocols requirements : %v", err)
		}
	}
	return nil
}

func (f *File) resolveSignatureRequirements(reqs []swift.TargetGenericRequirement) (err error) {
	for idx := range reqs {
		req := &reqs[idx]
		req.Param, err = f.makeSymbolicMangledNameStringRef(req.ParamOff.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to get signature requirement param name: %v", err)
		}
		req.Kind, err = f.signatureRequirementKind(&req.TargetGenericRequirementDescriptor)
		if err != nil {
			return err
		}
	}
	return nil
}

func (f *File) signatureRequirementKind(
	req *swift.TargetGenericRequirementDescriptor,
) (string, error) {
	pointer := req.TypeOrProtocolOrConformanceOrLayoutOff
	switch req.Flags.Kind() {
	case swift.GRKindProtocol:
		return f.signatureRequirementProtocol(pointer)
	case swift.GRKindSameType, swift.GRKindBaseClass, swift.GRKSameShape:
		name, err := f.makeSymbolicMangledNameStringRef(pointer.GetRelPtrAddress())
		if err != nil {
			return "", fmt.Errorf("failed to read signature requirement type mangled name: %v", err)
		}
		return name, nil
	case swift.GRKindSameConformance:
		return f.signatureRequirementConformance(pointer.GetRelPtrAddress())
	case swift.GRKindLayout:
		return swift.GenericRequirementLayoutKind(pointer.RelOff).String(), nil
	case swift.GRKindInvertedProtocols:
		return swift.InvertibleProtocolSet(uint32(pointer.RelOff) >> 16).String(), nil
	default:
		return "", fmt.Errorf("unknown signature requirement kind: %v", req.Flags.Kind())
	}
}

// signatureRequirementProtocol returns the name of the protocol, or an empty
// string if its pointer is null and has no bind.
func (f *File) signatureRequirementProtocol(
	pointer swift.RelativeIndirectablePointer,
) (string, error) {
	protPtr := swift.RelativeTargetProtocolDescriptorPointer{
		Address: pointer.Address,
		RelOff:  pointer.RelOff,
	}
	if protPtr.IsObjC() {
		return f.signatureRequirementObjCProtocol(protPtr)
	}
	ptr, err := pointer.GetAddress(f.GetPointerAtAddress)
	if err != nil {
		return "", fmt.Errorf("failed to read signature requirement protocol pointer: %v", err)
	}
	if ptr == 0 {
		return f.boundContext(pointer.GetRelPtrAddress() &^ 1).Name, nil
	}
	if bind, err := f.GetBindName(ptr); err == nil {
		return bind, nil
	}
	pc, err := f.getContextDesc(ptr)
	if err != nil {
		return "", fmt.Errorf("failed to read signature requirement protocol: %v", err)
	}
	if pc.Parent != "" {
		return fmt.Sprintf("%s.%s", pc.Parent, pc.Name), nil
	}
	return pc.Name, nil
}

func (f *File) signatureRequirementObjCProtocol(
	pointer swift.RelativeTargetProtocolDescriptorPointer,
) (string, error) {
	ptr, err := pointer.GetAddress(f.GetPointerAtAddress)
	if err != nil {
		return "", fmt.Errorf("failed to read signature requirement objc protocol pointer: %v", err)
	}
	ptr, err = f.GetPointerAtAddress(ptr + 8)
	if err != nil {
		return "", fmt.Errorf("failed to read signature requirement objc protocol name pointer: %v",
			err)
	}
	name, err := f.GetCString(ptr)
	if err != nil {
		return "", fmt.Errorf("failed to read signature requirement objc protocol name: %v", err)
	}
	return name, nil
}

func (f *File) signatureRequirementConformance(addr uint64) (string, error) {
	f.cr.SeekToAddr(addr)
	var pc swift.TargetProtocolConformanceDescriptor
	if err := pc.Read(f.cr, addr); err != nil {
		return "", fmt.Errorf(
			"failed to read signature requirement protocol conformance descriptor: %v", err)
	}
	name, err := f.GetCString(pc.ProtocolOffsest.GetRelPtrAddress())
	if err != nil {
		return "", fmt.Errorf(
			"failed to read signature requirement protocol conformance descriptor: %v", err)
	}
	return name, nil
}

func (f *File) readProtocolConformance(r io.ReadSeeker, addr uint64) (pcd *swift.ConformanceDescriptor, err error) {
	off, _ := r.Seek(0, io.SeekCurrent) // save offset

	pcd = &swift.ConformanceDescriptor{Address: addr}

	if err := pcd.TargetProtocolConformanceDescriptor.Read(f.cr, pcd.Address); err != nil {
		return nil, fmt.Errorf("failed to read swift TargetProtocolConformanceDescriptor: %v", err)
	}

	if pcd.Flags.IsRetroactive() {
		curr, _ := r.Seek(0, io.SeekCurrent)
		pcd.Retroactive = &swift.RelativeString{}
		pcd.Retroactive.Address = pcd.Address + uint64(curr-off)
		if err := binary.Read(r, f.ByteOrder, &pcd.Retroactive.RelOff); err != nil {
			return nil, fmt.Errorf("failed to read retroactive conformance descriptor header: %v", err)
		}
	}

	if pcd.Flags.GetNumConditionalRequirements() > 0 {
		pcd.ConditionalRequirements = make([]swift.TargetGenericRequirement, pcd.Flags.GetNumConditionalRequirements())
		for i := 0; i < pcd.Flags.GetNumConditionalRequirements(); i++ {
			curr, _ := r.Seek(0, io.SeekCurrent)
			if err := pcd.ConditionalRequirements[i].Read(r, pcd.Address+uint64(curr-off)); err != nil {
				return nil, fmt.Errorf("failed to read conditional requirement: %v", err)
			}
		}
	}

	if pcd.Flags.NumConditionalPackShapeDescriptors() > 0 {
		pcd.ConditionalPackShapes = make([]swift.GenericPackShapeDescriptor, pcd.Flags.NumConditionalPackShapeDescriptors())
		if err := binary.Read(r, f.ByteOrder, &pcd.ConditionalPackShapes); err != nil {
			return nil, fmt.Errorf("failed to read conditional pack shape descriptors: %v", err)
		}
	}

	if pcd.Flags.HasResilientWitnesses() {
		var rwit swift.TargetResilientWitnessesHeader
		if err := binary.Read(r, f.ByteOrder, &rwit); err != nil {
			return nil, fmt.Errorf("failed to read resilient witnesses offset: %v", err)
		}
		const maxResilientWitnesses = 65536
		if rwit.NumWitnesses > maxResilientWitnesses {
			return nil, fmt.Errorf("implausible witness count %d", rwit.NumWitnesses)
		}
		pcd.ResilientWitnesses = make([]swift.ResilientWitnesses, rwit.NumWitnesses)
		for i := 0; i < int(rwit.NumWitnesses); i++ {
			curr, _ := r.Seek(0, io.SeekCurrent) // save offset
			if err := pcd.ResilientWitnesses[i].Read(r, pcd.Address+uint64(curr-off)); err != nil {
				return nil, fmt.Errorf("failed to read protocols requirements : %v", err)
			}
		}
	}

	if pcd.Flags.HasGenericWitnessTable() {
		pcd.GenericWitnessTable = &swift.TargetGenericWitnessTable{}
		if err := binary.Read(r, f.ByteOrder, pcd.GenericWitnessTable); err != nil {
			return nil, fmt.Errorf("failed to read generic witness table: %v", err)
		}
	}

	paddr, err := pcd.ProtocolOffsest.GetAddress(f.GetPointerAtAddress)
	if err != nil {
		return nil, fmt.Errorf("failed to read protocol offset pointer flags(%s): %v", pcd.Flags.String(), err)
	}
	if paddr == 0 {
		pcd.Protocol = "<stripped>"
		paddr = pcd.ProtocolOffsest.GetRelPtrAddress()
		if (paddr & 1) == 1 {
			paddr = paddr &^ 1
		}
		if bind, err := f.GetBindName(paddr); err == nil {
			pcd.Protocol = bind
		}
	} else if bind, err := f.GetBindName(paddr); err == nil {
		pcd.Protocol = bind
	} else {
		ctx, err := f.getContextDesc(pcd.ProtocolOffsest.GetRelPtrAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to read protocol name: %v", err)
		}
		pcd.Protocol = ctx.Name
		if len(ctx.Parent) > 0 {
			pcd.Protocol = ctx.Parent + "." + pcd.Protocol
		}
	}

	// parse type reference
	switch pcd.Flags.GetTypeReferenceKind() {
	case swift.DirectTypeDescriptor:
		pcd.TypeRef, err = f.readTypeAtAddress(pcd.TypeRefOffsest.GetRelPtrAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to read type: %v", err)
		}
	case swift.IndirectTypeDescriptor:
		addr, err := pcd.TypeRefOffsest.GetAddress(f.GetPointerAtAddress)
		if err != nil {
			return nil, fmt.Errorf("failed to get indirect type descriptor address: %v", err)
		}
		pcd.TypeRef, err = f.readIndirectTypeDescriptor(addr)
		if err != nil {
			return nil, err
		}
	case swift.DirectObjCClassName:
		name, err := f.GetCString(pcd.TypeRefOffsest.GetRelPtrAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to read swift objc class name: %v", err)
		}
		pcd.TypeRef = &swift.Type{
			Address: pcd.TypeRefOffsest.GetRelPtrAddress(),
			Name:    name,
			Kind:    swift.CDKindClass,
			Parent:  nil,
		}
	case swift.IndirectObjCClass:
		addr, err := pcd.TypeRefOffsest.GetAddress(f.GetPointerAtAddress)
		if err != nil {
			return nil, fmt.Errorf("failed to get indirect type descriptor address: %v", err)
		}
		ptr, err := f.GetPointerAtAddress(addr)
		if err != nil {
			return nil, fmt.Errorf("failed to get indirect type descriptor pointer: %v", err)
		}
		name, err := f.GetCString(ptr)
		if err != nil {
			return nil, fmt.Errorf("failed to read swift indirect objc class name : %v", err)
		}
		pcd.TypeRef = &swift.Type{
			Address: ptr,
			Name:    name,
			Kind:    swift.CDKindClass,
			Parent:  nil,
		}
	}

	for idx, req := range pcd.ConditionalRequirements {
		pcd.ConditionalRequirements[idx].Param, err = f.makeSymbolicMangledNameStringRef(req.ParamOff.GetAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to get conditional requirement param name: %v", err)
		}
		switch req.Flags.Kind() {
		case swift.GRKindProtocol:
			protPtr := swift.RelativeTargetProtocolDescriptorPointer{
				Address: req.TypeOrProtocolOrConformanceOrLayoutOff.Address,
				RelOff:  req.TypeOrProtocolOrConformanceOrLayoutOff.RelOff,
			}
			if protPtr.IsObjC() {
				ptr, err := protPtr.GetAddress(f.GetPointerAtAddress)
				if err != nil {
					return nil, fmt.Errorf("failed to read conditional requirement objc protocol pointer: %v", err)
				}
				ptr, err = f.GetPointerAtAddress(ptr + 8)
				if err != nil {
					return nil, fmt.Errorf("failed to read conditional requirement objc protocol name pointer: %v", err)
				}
				pcd.ConditionalRequirements[idx].Kind, err = f.GetCString(ptr)
				if err != nil {
					return nil, fmt.Errorf("failed to read conditional requirement objc protocol name: %v", err)
				}
			} else {
				ptr, err := req.TypeOrProtocolOrConformanceOrLayoutOff.GetAddress(f.GetPointerAtAddress)
				if err != nil {
					return nil, fmt.Errorf("failed to read conditional requirement protocol pointer: %v", err)
				}
				if ptr == 0 {
					ptr = req.TypeOrProtocolOrConformanceOrLayoutOff.GetRelPtrAddress()
					if (ptr & 1) == 1 {
						ptr = ptr &^ 1
					}
					if bind, err := f.GetBindName(ptr); err == nil {
						pcd.ConditionalRequirements[idx].Kind = bind
					}
				} else if bind, err := f.GetBindName(ptr); err == nil {
					pcd.ConditionalRequirements[idx].Kind = bind
				} else {
					f.cr.SeekToAddr(ptr)
					pc, err := f.getContextDesc(ptr)
					if err != nil {
						return nil, fmt.Errorf("failed to read conditional requirement protocol: %v", err)
					}
					if pc.Parent != "" {
						pcd.ConditionalRequirements[idx].Kind = fmt.Sprintf("%s.%s", pc.Parent, pc.Name)
					} else {
						pcd.ConditionalRequirements[idx].Kind = pc.Name
					}
				}
			}
		case swift.GRKindSameType, swift.GRKindBaseClass, swift.GRKSameShape:
			pcd.ConditionalRequirements[idx].Kind, err = f.makeSymbolicMangledNameStringRef(req.TypeOrProtocolOrConformanceOrLayoutOff.GetRelPtrAddress())
			if err != nil {
				return nil, fmt.Errorf("failed to read conditional requirement type mangled name: %v", err)
			}
		case swift.GRKindSameConformance:
			f.cr.SeekToAddr(req.TypeOrProtocolOrConformanceOrLayoutOff.GetRelPtrAddress())
			var pc swift.TargetProtocolConformanceDescriptor
			if err := pc.Read(f.cr, req.TypeOrProtocolOrConformanceOrLayoutOff.GetRelPtrAddress()); err != nil {
				return nil, fmt.Errorf("failed to read conditional requirement protocol conformance descriptor: %v", err)
			}
			pcd.ConditionalRequirements[idx].Kind, err = f.GetCString(pc.ProtocolOffsest.GetRelPtrAddress())
			if err != nil {
				return nil, fmt.Errorf("failed to read conditional requirement protocol conformance descriptor: %v", err)
			}
		case swift.GRKindLayout:
			pcd.ConditionalRequirements[idx].Kind = swift.GenericRequirementLayoutKind(req.TypeOrProtocolOrConformanceOrLayoutOff.RelOff).String()
		case swift.GRKindInvertedProtocols:
			pcd.ConditionalRequirements[idx].Kind = swift.InvertibleProtocolSet(uint32(req.TypeOrProtocolOrConformanceOrLayoutOff.RelOff) >> 16).String()
		default:
			return nil, fmt.Errorf("unknown conditional requirement kind: %v", req.Flags.Kind())
		}
	}

	for idx, wit := range pcd.ResilientWitnesses {
		addr, err := wit.RequirementOff.GetAddress(f.GetPointerAtAddress)
		if err != nil {
			return nil, fmt.Errorf("failed to read resilient witness requirement address: %v", err)
		}
		if addr == 0 {
			pcd.ResilientWitnesses[idx].Symbol = "<stripped>"
			addr = wit.RequirementOff.GetRelPtrAddress()
			if (addr & 1) == 1 {
				addr = addr &^ 1
			}
			if bind, err := f.GetBindName(addr); err == nil {
				pcd.ResilientWitnesses[idx].Symbol = bind
			}
		} else {
			if bind, err := f.GetBindName(addr); err == nil {
				pcd.ResilientWitnesses[idx].Symbol = bind
			} else if syms, err := f.FindAddressSymbols(addr); err == nil {
				if len(syms) > 0 {
					for _, s := range syms {
						if !s.Type.IsDebugSym() {
							pcd.ResilientWitnesses[idx].Symbol = s.Name
							break
						}
					}
				}
			} else {
				if err := f.cr.SeekToAddr(addr); err != nil {
					return nil, fmt.Errorf("failed to seek to resilient witness requirement address: %v", err)
				}
				if err := pcd.ResilientWitnesses[idx].Requirement.Read(f.cr, addr); err != nil {
					return nil, fmt.Errorf("failed to read target protocol requirement: %v", err)
				}
				if wit.ImplOff.IsSet() {
					if syms, err := f.FindAddressSymbols(wit.ImplOff.GetAddress()); err == nil {
						if len(syms) > 0 {
							for _, s := range syms {
								if !s.Type.IsDebugSym() {
									pcd.ResilientWitnesses[idx].Symbol = s.Name
									break
								}
							}
						}
					}
				}
			}
		}
	}

	if pcd.WitnessTablePatternOffsest.IsSet() {
		ptr, err := f.GetPointerAtAddress(pcd.WitnessTablePatternOffsest.GetAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to read witness table pattern address pointer: %v", err)
		}
		var wtpname string
		if ptr != pcd.Address && ptr+f.preferredLoadAddress() != pcd.Address {
			ctx, err := f.getContextDesc(ptr)
			if err != nil {
				return nil, fmt.Errorf("failed to read witness table pattern name: %v", err)
			}
			wtpname = ctx.Name
			// f.cr.SeekToAddr(pcd.WitnessTablePatternOffsest.GetAddress())
			// wtpname, err := f.readType(f.cr, pcd.WitnessTablePatternOffsest.GetAddress())
			// if err != nil {
			// 	return nil, fmt.Errorf("failed to read witness table pattern name: %v", err)
			// }
		}
		pcd.WitnessTablePattern = &swift.PCDWitnessTable{
			Address: pcd.WitnessTablePatternOffsest.GetAddress(),
			Name:    wtpname,
		}
	}

	if pcd.Retroactive != nil {
		ctx, err := f.getContextDesc(pcd.Retroactive.GetAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to read retroactive name: %v", err)
		}
		pcd.Retroactive.Name = ctx.Name
	}

	return pcd, nil
}

func (f *File) readIndirectTypeDescriptor(addr uint64) (*swift.Type, error) {
	rawPtr, err := f.readRawPointerAtAddress(addr, int(f.pointerSize()))
	if err != nil {
		return nil, fmt.Errorf("failed to get indirect type descriptor pointer: %v", err)
	}
	if f.customPointerConverter || f.vma.IsContentRebased {
		return f.readConvertedIndirectType(addr, f.vma.Convert(rawPtr))
	}
	if bindName, ordinal, addend, bindErr := f.bindInfoAt(addr, rawPtr); bindErr == nil {
		if ordinal == types.BIND_SPECIAL_DYLIB_SELF {
			if localAddr, ok := f.resolveLocalBindAddress(bindName, addend); ok {
				return f.readSwiftTypeContext(localAddr)
			}
		}
		bindAddr := rawPtr
		if bindAddr == 0 {
			bindAddr = addr &^ 1
		}
		return &swift.Type{Address: bindAddr, Name: bindName}, nil
	}
	return f.readConvertedIndirectType(addr, f.resolveSlotPointer(addr, rawPtr))
}

func (f *File) readConvertedIndirectType(addr, ptr uint64) (*swift.Type, error) {
	if ptr == 0 {
		clean := addr &^ 1
		if bind, err := f.GetBindName(clean); err == nil {
			return &swift.Type{Address: clean, Name: bind}, nil
		}
		return &swift.Type{Address: clean, Name: "<stripped>"}, nil
	}
	if bind, err := f.GetBindName(ptr); err == nil {
		return &swift.Type{Address: ptr, Name: bind}, nil
	}
	return f.readSwiftTypeContext(ptr)
}

func (f *File) readSwiftTypeContext(addr uint64) (*swift.Type, error) {
	if err := f.cr.SeekToAddr(addr); err != nil {
		return nil, fmt.Errorf("failed to seek to context descriptor %#x: %v", addr, err)
	}
	ctx, err := f.getContextDesc(addr)
	if err != nil {
		return nil, fmt.Errorf("failed to get parent: %v", err)
	}
	return &swift.Type{
		Address: addr,
		Name:    ctx.Name,
		Parent:  &swift.Type{Name: ctx.Parent},
	}, nil
}

func (f *File) parseOpaqueType(r io.ReadSeeker, typ *swift.Type) (err error) {
	off, _ := r.Seek(0, io.SeekCurrent) // save offset

	var ot swift.OpaqueType
	if err := ot.TargetContextDescriptor.Read(r, typ.Address); err != nil {
		return fmt.Errorf("failed to read swift opaque type descriptor: %v", err)
	}

	if ot.Flags.IsGeneric() {
		ot.GenericContext = &swift.GenericContext{}
		if err := binary.Read(r, f.ByteOrder, &ot.GenericContext.TargetGenericContextDescriptorHeader); err != nil {
			return fmt.Errorf("failed to read generic header: %v", err)
		}
		ot.GenericContext.Parameters = make([]swift.GenericParamDescriptor, ot.GenericContext.NumParams)
		if err := binary.Read(r, f.ByteOrder, &ot.GenericContext.Parameters); err != nil {
			return fmt.Errorf("failed to read generic params: %v", err)
		}
		curr, _ := r.Seek(0, io.SeekCurrent)
		r.Seek(int64(Align(uint64(curr), 4)), io.SeekStart)
		ot.GenericContext.Requirements = make([]swift.TargetGenericRequirementDescriptor, ot.GenericContext.NumRequirements)
		for i := 0; i < int(ot.GenericContext.NumRequirements); i++ {
			curr, _ = r.Seek(0, io.SeekCurrent)
			if err := ot.GenericContext.Requirements[i].Read(r, typ.Address+uint64(curr-off)); err != nil {
				return fmt.Errorf("failed to read generic requirement: %v", err)
			}
		}
		if ot.GenericContext.Flags.HasTypePacks() {
			var hdr swift.GenericPackShapeHeader
			if err := binary.Read(r, f.ByteOrder, &hdr); err != nil {
				return fmt.Errorf("failed to read generic pack shape header: %v", err)
			}
			ot.GenericContext.TypePacks = make([]swift.GenericPackShapeDescriptor, hdr.NumPacks)
			if err := binary.Read(r, f.ByteOrder, &ot.GenericContext.TypePacks); err != nil {
				return fmt.Errorf("failed to read generic pack shape descriptors: %v", err)
			}
		}
		if err := f.skipSwiftGenericContextTail(r,
			ot.GenericContext.Flags, ot.GenericContext.NumParams); err != nil {
			return err
		}
	}

	if uint32(ot.Flags.KindSpecific()) > 0 { // TypeArgs
		for i := 0; i < int(ot.Flags.KindSpecific()); i++ {
			curr, _ := r.Seek(0, io.SeekCurrent)
			var reloff int32
			if err := binary.Read(r, f.ByteOrder, &reloff); err != nil {
				return fmt.Errorf("failed to read type arg relative offset: %v", err)
			}
			ot.TypeArgs = append(ot.TypeArgs, swift.RelativeString{
				RelativeDirectPointer: swift.RelativeDirectPointer{
					Address: typ.Address + uint64(curr-off),
					RelOff:  reloff,
				},
				Name: "",
			})
		}
		for idx, targ := range ot.TypeArgs {
			ot.TypeArgs[idx].Name, err = f.makeSymbolicMangledNameStringRef(targ.GetAddress())
			if err != nil {
				return fmt.Errorf("failed to read type arg name: %v", err)
			}
		}
	}

	if ot.ParentOffset.IsSet() {
		f.cr.SeekToAddr(ot.ParentOffset.GetAddress())
		ctx, err := f.getContextDesc(ot.ParentOffset.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to get parent: %v", err)
		}
		typ.Parent = &swift.Type{
			Address: ot.ParentOffset.GetAddress(),
			Name:    ctx.Name,
			Parent: &swift.Type{
				Name: ctx.Parent,
			},
		}
	}

	curr, _ := r.Seek(0, io.SeekCurrent)
	typ.Size = int64(curr - off)
	typ.Type = ot

	return nil
}

func (f *File) parseClassDescriptor(r io.ReadSeeker, typ *swift.Type) (err error) {
	c := newSwiftCursor(r, typ.Address)

	var class swift.Class
	if err := c.read(&class.TargetClassDescriptor); err != nil {
		return fmt.Errorf("failed to read %T: %v", class.TargetClassDescriptor, err)
	}
	if err := f.readClassParts(c, &class); err != nil {
		return err
	}
	if err := f.resolveSuperclass(&class); err != nil {
		return err
	}

	err = f.resolveTypeContext(typ, &class.TargetTypeContextDescriptor, class.GenericContext)
	if err != nil {
		return err
	}

	if err := f.resolveVTable(class.VTable, typ.Fields); err != nil {
		return err
	}

	typ.Size = int64(c.addr() - typ.Address)
	typ.Type = class

	return nil
}

// readClassParts reads the optional parts that follow a class descriptor.
func (f *File) readClassParts(c swiftCursor, class *swift.Class) (err error) {
	flags := class.Flags.KindSpecific()

	class.GenericContext, err = f.readTypeGenericContext(c, class.Flags)
	if err != nil {
		return err
	}
	if flags.HasResilientSuperclass() {
		class.ResilientSuperclass = &swift.ResilientSuperclass{}
		if err := c.read(&class.ResilientSuperclass.TargetResilientSuperclass); err != nil {
			return fmt.Errorf("failed to read resilient superclass: %v", err)
		}
	}
	class.ForeignMetadata, class.SingletonMetadata, err = readMetadataInitialization(c, flags)
	if err != nil {
		return err
	}
	if err := f.readClassMethods(c, class); err != nil {
		return err
	}
	if class.HasObjCResilientClassStub() {
		class.ObjCResilientClassStubInfo = &swift.TargetObjCResilientClassStubInfo{}
		if err := c.read(class.ObjCResilientClassStubInfo); err != nil {
			return fmt.Errorf("failed to read objc resilient class stub: %v", err)
		}
	}
	return f.readClassPrespecializations(c, class)
}

func (f *File) readClassMethods(c swiftCursor, class *swift.Class) (err error) {
	if class.Flags.KindSpecific().HasVTable() {
		class.VTable = &swift.VTable{}
		err := binary.Read(c, f.ByteOrder, &class.VTable.TargetVTableDescriptorHeader)
		if err != nil {
			return fmt.Errorf("failed to read vtable header: %v", err)
		}
		class.VTable.Methods, err = readSwiftRecords[swift.Method](c, class.VTable.VTableSize)
		if err != nil {
			return fmt.Errorf("failed to read vtable method descriptor: %v", err)
		}
	}
	if class.Flags.KindSpecific().HasOverrideTable() {
		var ohdr swift.TargetOverrideTableHeader
		if err := binary.Read(c, f.ByteOrder, &ohdr); err != nil {
			return fmt.Errorf("failed to read method override table header: %v", err)
		}
		class.MethodOverrides, err = readSwiftRecords[swift.TargetMethodOverrideDescriptor](
			c, ohdr.NumEntries)
		if err != nil {
			return fmt.Errorf("failed to read method override table entry: %v", err)
		}
	}
	return nil
}

func (f *File) readClassPrespecializations(c swiftCursor, class *swift.Class) (err error) {
	if !class.Flags.KindSpecific().HasCanonicalMetadataPrespecializations() {
		return nil
	}
	class.Metadatas, class.CachingOnceToken, err = f.readCanonicalMetadatas(c)
	if err != nil {
		return err
	}
	class.MetadataAccessors, err =
		readSwiftRecords[swift.TargetCanonicalSpecializedMetadataAccessorsListEntry](
			c, uint32(len(class.Metadatas)))
	if err != nil {
		return fmt.Errorf("failed to read canonical metadata accessors list entry: %v", err)
	}
	return f.resolveMetadatas(class.Metadatas)
}

// resolveSuperclass sets the names of the class's superclass, and makes the
// field offsets of a class with a resilient one absolute.
func (f *File) resolveSuperclass(class *swift.Class) (err error) {
	if class.ResilientSuperclass != nil {
		if class.FieldOffsetVectorOffset != 0 {
			bounds := class.MetadataNegativeSizeInWordsORResilientMetadataBounds
			class.FieldOffsetVectorOffset += bounds
			// FIXME: what the hell are field offset vectors?
		}
		class.ResilientSuperclass.Type, err = f.resilientSuperclass(class)
		if err != nil {
			return err
		}
	}
	if class.SuperclassType.IsSet() {
		class.SuperClass, err = f.makeSymbolicMangledNameStringRef(class.SuperclassType.GetAddress())
		if err != nil {
			return fmt.Errorf("failed to read swift class superclass mangled name: %v", err)
		}
	}
	return nil
}

// FIXME: this hasn't been tested for the ObjC kinds and will probably fail when
// they are read as contextDescs
func (f *File) resilientSuperclass(class *swift.Class) (*swift.Type, error) {
	var addr uint64
	var err error
	switch class.Flags.KindSpecific().ResilientSuperclassReferenceKind() {
	case swift.DirectTypeDescriptor, swift.DirectObjCClassName:
		addr = class.ResilientSuperclass.Superclass.GetAddress()
	case swift.IndirectTypeDescriptor, swift.IndirectObjCClass:
		addr, err = f.GetPointerAtAddress(class.ResilientSuperclass.Superclass.GetAddress())
		if err != nil {
			return nil, fmt.Errorf("failed to read targer relative direct pointer: %v", err)
		}
	}
	typ := &swift.Type{Address: class.ParentOffset.GetAddress(), Parent: &swift.Type{}}
	if bind, err := f.GetBindName(addr); err == nil {
		typ.Name = bind
		return typ, nil
	}
	rsc, err := f.getContextDesc(addr)
	if err != nil {
		return nil, fmt.Errorf("failed to get parent: %v", err)
	}
	typ.Name, typ.Parent.Name = rsc.Name, rsc.Parent
	return typ, nil
}

// resolveVTable sets the addresses and symbols of the methods, if there is a vtable.
func (f *File) resolveVTable(vtable *swift.VTable, fields *swift.Field) (err error) {
	if vtable == nil {
		return nil
	}
	for idx := range vtable.Methods {
		method := &vtable.Methods[idx]
		// set address
		if method.Flags.IsAsync() {
			f.cr.SeekToAddr(method.Impl.GetRelPtrAddress())
			method.Address, err = method.Impl.GetAddress(f.cr)
			if err != nil {
				return fmt.Errorf("failed to read targer relative direct pointer: %v", err)
			}
		} else {
			method.Address = method.Impl.GetRelPtrAddress()
		}
		method.Symbol = f.firstSymbolName(method.Address)
	}
	if fields != nil { // enrich vtable with field var getter/setter/modifiers
		nameAccessors(vtable.Methods, fields.Records)
	}
	return nil
}

// firstSymbolName returns the name of the first symbol at addr that is not a
// debug symbol, or an empty string.
func (f *File) firstSymbolName(addr uint64) string {
	syms, err := f.FindAddressSymbols(addr)
	if err != nil {
		return ""
	}
	for _, s := range syms {
		if !s.Type.IsDebugSym() {
			return s.Name
		}
	}
	return ""
}

// nameAccessors names the methods without a symbol that are accessors of the
// vars among fields. The accessors of each var follow each other: a getter, a
// setter and a modify coroutine.
func nameAccessors(methods []swift.Method, fields []swift.FieldRecord) {
	vars := slices.DeleteFunc(slices.Clone(fields), func(field swift.FieldRecord) bool {
		return !field.Flags.IsVar()
	})
	if len(vars)*3 > len(methods) {
		return
	}
	for idx := 1; idx < len(methods) && len(vars) > 0; idx++ {
		if methods[idx].Flags.Kind() != swift.MDKModifyCoroutine ||
			methods[idx-1].Flags.Kind() != swift.MDKSetter {
			continue
		}
		if idx > 1 && methods[idx-2].Flags.Kind() == swift.MDKGetter {
			nameAccessor(&methods[idx-2], vars[0].Name)
			nameAccessor(&methods[idx-1], vars[0].Name)
		}
		nameAccessor(&methods[idx], vars[0].Name)
		vars = vars[1:]
	}
}

func nameAccessor(method *swift.Method, name string) {
	if method.Symbol != "" {
		return
	}
	method.Symbol = fmt.Sprintf("%s.%s",
		strings.TrimPrefix(name, "$__lazy_storage_$_"), method.Flags.Kind())
	if method.Impl.IsSet() {
		method.Symbol += fmt.Sprintf(".sub_%x", method.Address)
	}
}

func (f *File) parseStructDescriptor(r io.ReadSeeker, typ *swift.Type) (err error) {
	c := newSwiftCursor(r, typ.Address)

	var st swift.Struct
	if err := c.read(&st.TargetStructDescriptor); err != nil {
		return fmt.Errorf("failed to read %T: %v", st.TargetStructDescriptor, err)
	}
	st.GenericContext, err = f.readTypeGenericContext(c, st.Flags)
	if err != nil {
		return err
	}
	st.ForeignMetadata, st.SingletonMetadata, err = readMetadataInitialization(
		c, st.Flags.KindSpecific())
	if err != nil {
		return err
	}
	st.Metadatas, st.CachingOnceToken, err = f.readValuePrespecializations(
		c, st.Flags.KindSpecific())
	if err != nil {
		return err
	}

	err = f.resolveTypeContext(typ, &st.TargetTypeContextDescriptor, st.GenericContext)
	if err != nil {
		return err
	}

	typ.Size = int64(c.addr() - typ.Address)
	typ.Type = st

	return nil
}

func (f *File) parseEnumDescriptor(r io.ReadSeeker, typ *swift.Type) (err error) {
	c := newSwiftCursor(r, typ.Address)

	var enum swift.Enum
	if err := c.read(&enum.TargetEnumDescriptor); err != nil {
		return fmt.Errorf("failed to read %T: %v", enum.TargetEnumDescriptor, err)
	}
	enum.GenericContext, err = f.readTypeGenericContext(c, enum.Flags)
	if err != nil {
		return err
	}
	enum.ForeignMetadata, enum.SingletonMetadata, err = readMetadataInitialization(
		c, enum.Flags.KindSpecific())
	if err != nil {
		return err
	}
	enum.Metadatas, enum.CachingOnceToken, err = f.readValuePrespecializations(
		c, enum.Flags.KindSpecific())
	if err != nil {
		return err
	}

	err = f.resolveTypeContext(typ, &enum.TargetTypeContextDescriptor, enum.GenericContext)
	if err != nil {
		return err
	}

	typ.Size = int64(c.addr() - typ.Address)
	typ.Type = enum

	return nil
}

// readTypeGenericContext returns nil if the type is not generic.
func (f *File) readTypeGenericContext(
	c swiftCursor, flags swift.ContextDescriptorFlags,
) (*swift.TypeGenericContext, error) {
	if !flags.IsGeneric() {
		return nil, nil
	}
	ctx := &swift.TypeGenericContext{}
	if err := c.read(&ctx.TargetTypeGenericContextDescriptorHeader); err != nil {
		return nil, fmt.Errorf("failed to read generic header: %v", err)
	}
	ctx.Parameters = make([]swift.GenericParamDescriptor, ctx.Base.NumParams)
	if err := binary.Read(c, f.ByteOrder, &ctx.Parameters); err != nil {
		return nil, fmt.Errorf("failed to read generic params: %v", err)
	}
	curr, _ := c.Seek(0, io.SeekCurrent)
	c.Seek(int64(Align(uint64(curr), 4)), io.SeekStart)
	var err error
	ctx.Requirements, err = readSwiftRecords[swift.TargetGenericRequirement](
		c, uint32(ctx.Base.NumRequirements))
	if err != nil {
		return nil, fmt.Errorf("failed to read generic requirement: %v", err)
	}
	if ctx.Base.Flags.HasTypePacks() {
		var hdr swift.GenericPackShapeHeader
		if err := binary.Read(c, f.ByteOrder, &hdr); err != nil {
			return nil, fmt.Errorf("failed to read generic pack shape header: %v", err)
		}
		ctx.TypePacks = make([]swift.GenericPackShapeDescriptor, hdr.NumPacks)
		if err := binary.Read(c, f.ByteOrder, &ctx.TypePacks); err != nil {
			return nil, fmt.Errorf("failed to read generic pack shape descriptors: %v", err)
		}
	}
	return ctx, f.skipSwiftGenericContextTail(c, ctx.Base.Flags, ctx.Base.NumParams)
}

// readMetadataInitialization returns the part that flags declare, if any.
func readMetadataInitialization(c swiftCursor, flags swift.TypeContextDescriptorFlags) (
	*swift.TargetForeignMetadataInitialization, *swift.TargetSingletonMetadataInitialization, error,
) {
	switch kind := flags.MetadataInitialization(); {
	case kind.Foreign():
		foreign := &swift.TargetForeignMetadataInitialization{}
		if err := c.read(foreign); err != nil {
			return nil, nil, fmt.Errorf("failed to read foreign metadata initialization: %v", err)
		}
		return foreign, nil, nil
	case kind.Singleton():
		singleton := &swift.TargetSingletonMetadataInitialization{}
		if err := c.read(singleton); err != nil {
			return nil, nil, fmt.Errorf("failed to read singleton metadata initialization: %v", err)
		}
		return nil, singleton, nil
	default:
		return nil, nil, nil
	}
}

// readValuePrespecializations reads the prespecialized metadata of a struct or
// enum, if flags declare any.
func (f *File) readValuePrespecializations(
	c swiftCursor, flags swift.TypeContextDescriptorFlags,
) ([]swift.Metadata, *swift.TargetCanonicalSpecializedMetadatasCachingOnceToken, error) {
	if !flags.HasCanonicalMetadataPrespecializations() {
		return nil, nil, nil
	}
	metadatas, token, err := f.readCanonicalMetadatas(c)
	if err != nil {
		return nil, nil, err
	}
	return metadatas, token, f.resolveMetadatas(metadatas)
}

func (f *File) readCanonicalMetadatas(c swiftCursor) (
	[]swift.Metadata, *swift.TargetCanonicalSpecializedMetadatasCachingOnceToken, error,
) {
	var lc swift.TargetCanonicalSpecializedMetadatasListCount
	if err := binary.Read(c, f.ByteOrder, &lc); err != nil {
		return nil, nil, fmt.Errorf("failed to read canonical metadata prespecialization: %v", err)
	}
	metadatas, err := readSwiftRecords[swift.Metadata](c, lc.Count)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read canonical metadata list entry: %v", err)
	}
	token := &swift.TargetCanonicalSpecializedMetadatasCachingOnceToken{}
	if err := c.read(token); err != nil {
		return nil, nil, fmt.Errorf("failed to read canonical metadata prespecialization: %v", err)
	}
	return metadatas, token, nil
}

// resolveMetadatas reads the metadata that each list entry refers to.
func (f *File) resolveMetadatas(metadatas []swift.Metadata) error {
	for idx := range metadatas {
		m := &metadatas[idx]
		f.cr.SeekToAddr(m.Metadata.GetAddress())
		if err := binary.Read(f.cr, f.ByteOrder, &m.TargetMetadata); err != nil {
			return fmt.Errorf("failed to read metadata: %w", err)
		}
		m.TypeDescriptor = f.vma.Convert(m.TypeDescriptor)
		m.TypeMetadataAddress = f.vma.Convert(m.TypeMetadataAddress)
	}
	return nil
}

// resolveTypeContext reads what the descriptor of a class, struct or enum refers to.
func (f *File) resolveTypeContext(
	typ *swift.Type, desc *swift.TargetTypeContextDescriptor, generic *swift.TypeGenericContext,
) (err error) {
	typ.Name, err = f.GetCString(desc.NameOffset.GetAddress())
	if err != nil {
		return fmt.Errorf("failed to read cstring: %v", err)
	}
	if desc.Flags.KindSpecific().HasImportInfo() {
		typ.ImportInfo, err = f.getTypeImportInfo(
			desc.NameOffset.GetAddress() + uint64(len(typ.Name)+1))
		if err != nil {
			return fmt.Errorf("failed to read type import info: %v", err)
		}
	}
	if _, err := f.resolveParent(typ, desc.ParentOffset); err != nil {
		return err
	}
	if generic != nil {
		if err := f.parseGenericContext(generic); err != nil {
			return fmt.Errorf("failed to parse %s generic context: %v", typ.Kind, err)
		}
	}
	return f.setTypeFields(typ, desc.FieldsOffset)
}

// resolveParent sets the type's parent and returns its context, or nil if there
// is none.
func (f *File) resolveParent(
	typ *swift.Type, parent swift.RelativeDirectPointer,
) (*swift.TargetModuleContext, error) {
	if !parent.IsSet() {
		return nil, nil
	}
	ctx, err := f.getContextDesc(parent.GetAddress())
	if err != nil {
		return nil, fmt.Errorf("failed to get parent: %v", err)
	}
	typ.Parent = &swift.Type{
		Address: parent.GetAddress(),
		Name:    ctx.Name,
		Parent: &swift.Type{
			Name: ctx.Parent,
		},
	}
	return ctx, nil
}

func (f *File) setTypeFields(typ *swift.Type, fields swift.RelativeDirectPointer) error {
	if !fields.IsSet() {
		return nil
	}
	addr := fields.GetAddress()
	if item, ok := f.swift[addr]; ok { // check cache
		if fd, ok := item.(*swift.Field); ok {
			typ.Fields = fd
		}
		return nil
	}
	r, err := f.swiftReader(addr)
	if err != nil {
		return fmt.Errorf("failed to read swift field: %w", err)
	}
	typ.Fields, err = f.readField(r, addr)
	if err != nil {
		return fmt.Errorf("failed to read swift field: %w", err)
	}
	return nil
}

func (f *File) parseGenericContext(ctx *swift.TypeGenericContext) (err error) {
	if ctx.DefaultInstantiationPattern.IsSet() {
		// read generic netadata pattern
		f.cr.SeekToAddr(ctx.DefaultInstantiationPattern.GetAddress())
		off, _ := f.cr.Seek(0, io.SeekCurrent)
		ctx.GenericMetadataPattern = &swift.GenericMetadataPattern{}
		if err := ctx.GenericMetadataPattern.Read(f.cr, ctx.DefaultInstantiationPattern.GetAddress()); err != nil {
			return fmt.Errorf("failed to read generic metadata pattern: %v", err)
		}
		// read value witness table pointer
		ctx.GenericMetadataPattern.ValueWitnessTable = &swift.ValueWitnessTable{}
		curr, _ := f.cr.Seek(0, io.SeekCurrent)
		if err := ctx.GenericMetadataPattern.ValueWitnessTable.RelativeDirectPointer.Read(f.cr, ctx.DefaultInstantiationPattern.GetAddress()+uint64(curr-off)); err != nil {
			return fmt.Errorf("failed to read generic metadata pattern: %v", err)
		}
		// read extra data pattern
		if ctx.GenericMetadataPattern.PatternFlags.HasExtraDataPattern() {
			ctx.GenericMetadataPattern.ExtraDataPattern = &swift.TargetGenericMetadataPartialPattern{}
			if err := ctx.GenericMetadataPattern.ExtraDataPattern.Read(f.cr, ctx.DefaultInstantiationPattern.GetAddress()); err != nil {
				return fmt.Errorf("failed to read generic metadata pattern extra data: %v", err)
			}
		}
		// TODO: put this back in when I know when to expect it
		// read value witness table
		// if ctx.GenericMetadataPattern.ValueWitnessTable.IsSet() {
		// 	if err := f.cr.SeekToAddr(ctx.GenericMetadataPattern.ValueWitnessTable.GetAddress()); err != nil {
		// 		return fmt.Errorf("failed to seek to generic metadata pattern value witness table: %v", err)
		// 	}
		// 	if err := binary.Read(f.cr, f.ByteOrder, &ctx.GenericMetadataPattern.ValueWitnessTable.TargetValueWitnessTable); err != nil {
		// 		return fmt.Errorf("failed to read generic metadata pattern: %v", err)
		// 	}
		// 	ctx.GenericMetadataPattern.ValueWitnessTable.TargetValueWitnessTable.Fixup(f.vma.Convert)
		// 	// fmt.Printf("enum value witness table flags: %s\n", ctx.GenericMetadataPattern.ValueWitnessTable.Flags())
		// 	if ctx.GenericMetadataPattern.ValueWitnessTable.HasEnumWitnesses() {
		// 		ctx.GenericMetadataPattern.ValueWitnessTable.EnumWitnessTable = &swift.TargetEnumValueWitnessTable{}
		// 		if err := binary.Read(f.cr, f.ByteOrder, ctx.GenericMetadataPattern.ValueWitnessTable.EnumWitnessTable); err != nil {
		// 			return fmt.Errorf("failed to read generic enum witness table: %v", err)
		// 		}
		// 		ctx.GenericMetadataPattern.ValueWitnessTable.EnumWitnessTable.Fixup(f.vma.Convert)
		// 	}
		// }
	}
	if ctx.Base.NumRequirements > 0 {
		// read requirements
		for idx, req := range ctx.Requirements {
			ctx.Requirements[idx].Param, err = f.makeSymbolicMangledNameStringRef(req.ParamOff.GetAddress())
			if err != nil {
				return fmt.Errorf("failed to read generic requirement param mangled name: %v", err)
			}
			switch req.Flags.Kind() {
			case swift.GRKindProtocol:
				protPtr := swift.RelativeTargetProtocolDescriptorPointer{
					Address: req.TypeOrProtocolOrConformanceOrLayoutOff.Address,
					RelOff:  req.TypeOrProtocolOrConformanceOrLayoutOff.RelOff,
				}
				if protPtr.IsObjC() {
					ptr, err := protPtr.GetAddress(f.GetPointerAtAddress)
					if err != nil {
						return fmt.Errorf("failed to read generic context requirement objc protocol pointer: %v", err)
					}
					ptr, err = f.GetPointerAtAddress(ptr + 8)
					if err != nil {
						return fmt.Errorf("failed to read generic context requirement objc protocol name pointer: %v", err)
					}
					ctx.Requirements[idx].Kind, err = f.GetCString(ptr)
					if err != nil {
						return fmt.Errorf("failed to read generic context requirement objc protocol name: %v", err)
					}
				} else {
					ptr, err := req.TypeOrProtocolOrConformanceOrLayoutOff.GetAddress(f.GetPointerAtAddress)
					if err != nil {
						return fmt.Errorf("failed to read generic requirement param protocol pointer: %v", err)
					}
					if ptr == 0 {
						ptr = req.TypeOrProtocolOrConformanceOrLayoutOff.GetRelPtrAddress()
						if (ptr & 1) == 1 {
							ptr = ptr &^ 1
						}
						if bind, err := f.GetBindName(ptr); err == nil {
							ctx.Requirements[idx].Kind = bind
						}
					} else if bind, err := f.GetBindName(ptr); err == nil {
						ctx.Requirements[idx].Kind = bind
					} else {
						f.cr.SeekToAddr(ptr)
						pc, err := f.getContextDesc(ptr)
						if err != nil {
							return fmt.Errorf("failed to read generic context requirement protocol: %v", err)
						}
						if pc.Parent != "" {
							ctx.Requirements[idx].Kind = fmt.Sprintf("%s.%s", pc.Parent, pc.Name)
						} else {
							ctx.Requirements[idx].Kind = pc.Name
						}
					}
				}
			case swift.GRKindSameType, swift.GRKindBaseClass, swift.GRKSameShape:
				ctx.Requirements[idx].Kind, err = f.makeSymbolicMangledNameStringRef(req.TypeOrProtocolOrConformanceOrLayoutOff.GetRelPtrAddress())
				if err != nil {
					return fmt.Errorf("failed to read generic requirement param mangled name: %v", err)
				}
			case swift.GRKindSameConformance:
				f.cr.SeekToAddr(req.TypeOrProtocolOrConformanceOrLayoutOff.GetRelPtrAddress())
				var pc swift.TargetProtocolConformanceDescriptor
				if err := pc.Read(f.cr, req.TypeOrProtocolOrConformanceOrLayoutOff.GetRelPtrAddress()); err != nil {
					return fmt.Errorf("failed to read protocol conformance descriptor: %v", err)
				}
				ctx.Requirements[idx].Kind, err = f.GetCString(pc.ProtocolOffsest.GetRelPtrAddress())
				if err != nil {
					return fmt.Errorf("failed to read protocol conformance descriptor: %v", err)
				}
			case swift.GRKindInvertedProtocols:
				ctx.Requirements[idx].Kind = swift.InvertibleProtocolSet(uint32(req.TypeOrProtocolOrConformanceOrLayoutOff.RelOff) >> 16).String()
			case swift.GRKindLayout:
				ctx.Requirements[idx].Kind = swift.GenericRequirementLayoutKind(req.TypeOrProtocolOrConformanceOrLayoutOff.RelOff).String()
			default:
				return fmt.Errorf("unknown generic requirement kind: %v", req.Flags.Kind())
			}
		}
	}
	return nil
}

// PreCache will precache all swift fields, types and built-in types (to hopefully improve performance)
func (f *File) PreCache() error {
	if _, err := f.GetSwiftFields(); err != nil {
		if !errors.Is(err, ErrSwiftSectionError) {
			return fmt.Errorf("failed to precache swift fields: %w", err)
		}
	}
	// if _, err := f.GetSwiftBuiltinTypes(); err != nil {
	// 	if !errors.Is(err, ErrSwiftSectionError) {
	// 		return fmt.Errorf("failed to precache swift builtin types: %w", err)
	// 	}
	// }
	if _, err := f.GetSwiftColocateTypeDescriptors(); err != nil {
		if !errors.Is(err, ErrSwiftSectionError) {
			return fmt.Errorf("failed to precache swift types: %w", err)
		}
	}
	return nil
}

/**********
* HELPERS *
***********/

func Align(addr uint64, align uint64) uint64 {
	return (addr + align - 1) &^ (align - 1)
}

const (
	ABIName           = `N`
	SymbolNamespace   = `S`
	RelatedEntityName = `R`

	CTypedef = `t`
)

func (f *File) getTypeImportInfo(addr uint64) (string, error) {
	var bstr []byte
	var parts []string

	if err := f.cr.SeekToAddr(addr); err != nil {
		return "", fmt.Errorf("failed to Seek to address %#x: %v", addr, err)
	}

	b := make([]byte, 1)

	for {
		_, err := f.cr.Read(b)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return "", fmt.Errorf("failed to read byte at address %#x: %v", addr, err)
		}
		if b[0] == 0 {
			if len(bstr) == 0 {
				break
			}
			parts = append(parts, string(bstr))
			bstr = []byte{}
		} else {
			bstr = append(bstr, b[0])
		}
	}

	var out strings.Builder
	for _, s := range parts {
		switch {
		case strings.HasPrefix(s, ABIName):
			out.WriteString(strings.TrimPrefix(s, string(ABIName)))
		case strings.HasPrefix(s, SymbolNamespace):
			namespace := strings.TrimPrefix(s, string(SymbolNamespace))
			if namespace != CTypedef {
				fmt.Printf("unknown import info symbol namespace (please notify the author): %s\n", namespace)
			}
		case strings.HasPrefix(s, RelatedEntityName):
			entity := strings.TrimPrefix(s, string(RelatedEntityName))
			if entity != "e" {
				fmt.Printf("unknown import info related entity (please notify the author): %s\n", entity)
			}
		}
	}

	return out.String(), nil
}

func (f *File) getAssociatedTypes(addr uint64) ([]string, error) {
	var out []string

	if err := f.cr.SeekToAddr(addr); err != nil {
		return nil, fmt.Errorf("failed to Seek to address %#x: %v", addr, err)
	}

	s, err := bufio.NewReader(f.cr).ReadString('\x00')
	if err != nil {
		return nil, fmt.Errorf("failed to read strubg at address %#x, %v", addr, err)
	}

	if len(s) > 0 {
		out = append(out, strings.Split(strings.TrimSuffix(s, "\x00"), " ")...)
	}

	return out, nil
}

func (f *File) symbolLookup(addr uint64) (string, error) {
	var err error
	var ptr uint64

	if (addr & 1) == 1 {
		addr = addr &^ 1
		ptr, err = f.GetPointerAtAddress(addr)
		if err != nil {
			return "", fmt.Errorf("failed to read protocol pointer @ %#x: %v", addr, err)
		}
	} else {
		ptr = addr
	}

	if name, ok := f.bindOrSymbolName(ptr); ok {
		return name, nil
	}
	return "", fmt.Errorf("failed to find symbol for address %#x", addr)
}

// bindOrSymbolName returns the name of the bind at addr or, without one, of the
// first symbol there that is not a debug symbol.
func (f *File) bindOrSymbolName(addr uint64) (string, bool) {
	if bind, err := f.GetBindName(addr); err == nil {
		return bind, true
	}
	if syms, err := f.FindAddressSymbols(addr); err == nil {
		for _, s := range syms {
			if !s.Type.IsDebugSym() {
				return s.Name, true
			}
		}
	}
	return "", false
}

func normalizeObjCProtocolSymbol(name string) string {
	switch {
	case strings.HasPrefix(name, "_OBJC_PROTOCOL_$_"):
		return strings.TrimPrefix(name, "_OBJC_PROTOCOL_$_")
	case strings.HasPrefix(name, "_OBJC_LABEL_PROTOCOL_$_"):
		return strings.TrimPrefix(name, "_OBJC_LABEL_PROTOCOL_$_")
	case strings.HasPrefix(name, "_OBJC_PROTOCOL_REFERENCE_$_"):
		return strings.TrimPrefix(name, "_OBJC_PROTOCOL_REFERENCE_$_")
	default:
		return name
	}
}

func (f *File) objcProtocolSymbolicName(addr uint64) (string, error) {
	candidates := make([]uint64, 0, 4)
	seen := make(map[uint64]struct{})
	addCandidate := func(candidate uint64) {
		if candidate == 0 {
			return
		}
		if _, ok := seen[candidate]; ok {
			return
		}
		seen[candidate] = struct{}{}
		candidates = append(candidates, candidate)
	}

	addCandidate(addr)
	if ptr, err := f.GetPointerAtAddress(addr); err == nil {
		addCandidate(ptr)
	}

	for _, candidate := range candidates {
		if bind, err := f.GetBindName(candidate); err == nil {
			name := normalizeObjCProtocolSymbol(bind)
			if len(name) > 0 {
				return name, nil
			}
		}

		if syms, err := f.FindAddressSymbols(candidate); err == nil {
			for _, s := range syms {
				if s.Type.IsDebugSym() {
					continue
				}
				name := normalizeObjCProtocolSymbol(s.Name)
				if len(name) > 0 {
					return name, nil
				}
			}
		}

		if name, err := f.objcProtocolNameAtAddress(candidate); err == nil && len(name) > 0 {
			return name, nil
		}

		if cstr, err := f.GetCString(candidate); err == nil && len(cstr) > 0 && isPrintableASCII(cstr) {
			return cstr, nil
		}
	}

	return "", fmt.Errorf("failed to resolve objective-c protocol symbolic ref at %#x", addr)
}

func (f *File) objcProtocolNameAtAddress(addr uint64) (string, error) {
	if f.pointerSize() != sizeOfInt64 {
		return "", fmt.Errorf("unsupported pointer size %d for objc protocol name resolution", f.pointerSize())
	}

	namePtr, err := f.GetPointerAtAddress(addr + sizeOfInt64)
	if err != nil {
		return "", fmt.Errorf("failed to read objc protocol name pointer @ %#x: %w", addr+sizeOfInt64, err)
	}
	if namePtr == 0 {
		return "", fmt.Errorf("objc protocol name pointer is null @ %#x", addr+sizeOfInt64)
	}

	name, err := f.GetCString(namePtr)
	if err != nil {
		return "", fmt.Errorf("failed to read objc protocol name @ %#x: %w", namePtr, err)
	}
	return name, nil
}

// getContextDesc reads the context descriptor at addr and the names of its
// ancestors. A set low bit in an address marks an indirect pointer.
func (f *File) getContextDesc(addr uint64) (*swift.TargetModuleContext, error) {
	ctx, ptr, err := f.readContextDesc(addr)
	if err != nil {
		return nil, err
	}

	visited := map[uint64]struct{}{ptr: {}}
	var ancestors []string // innermost first
	for child := ctx; child.ParentOffset.IsSet(); {
		parent, ptr, err := f.readContextDesc(child.ParentOffset.GetAddress())
		if err != nil {
			return nil, fmt.Errorf(
				"failed to read swift context descriptor parent context: %w", err)
		}
		if _, ok := visited[ptr]; ok {
			return nil, fmt.Errorf("swift context descriptor at %#x is its own ancestor", ptr)
		}
		visited[ptr] = struct{}{}
		if parent.Name != "" {
			ancestors = append(ancestors, parent.Name)
		}
		child = parent
	}
	slices.Reverse(ancestors)
	ctx.Parent = strings.Join(ancestors, ".")

	return ctx, nil
}

// readContextDesc reads one context descriptor, without its ancestors, and
// returns it with its resolved address. A descriptor that is unavailable in
// this binary yields a context without a parent, named by its bind or symbol
// when there is one, so that callers can continue without the qualification.
func (f *File) readContextDesc(addr uint64) (*swift.TargetModuleContext, uint64, error) {
	ptr, err := f.contextDescAddress(addr)
	if err != nil {
		return f.boundContext(addr &^ 1), addr &^ 1, nil
	}
	if ptr == 0 {
		return &swift.TargetModuleContext{}, 0, nil
	}

	descSize := uint64((swift.TargetModuleContextDescriptor{}).Size())
	if err := f.checkFileData(ptr, descSize); err != nil || f.cr.SeekToAddr(ptr) != nil {
		return f.externalContext(ptr), ptr, nil
	}

	ctx := &swift.TargetModuleContext{}
	if err := ctx.TargetModuleContextDescriptor.Read(f.cr, ptr); err != nil {
		// The address is in-range but doesn't contain a valid descriptor
		// (e.g., indirect pointer resolved to a non-descriptor location).
		return f.boundContext(ptr), ptr, nil
	}

	ctx.Name, err = f.contextName(&ctx.TargetModuleContextDescriptor)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read swift module context name: %w", err)
	}
	return ctx, ptr, nil
}

// contextName returns the descriptor's name, or "" if its kind has none.
func (f *File) contextName(desc *swift.TargetModuleContextDescriptor) (string, error) {
	switch desc.Flags.Kind() {
	case swift.CDKindModule, swift.CDKindProtocol, swift.CDKindClass, swift.CDKindStruct,
		swift.CDKindEnum:
		if desc.NameOffset.IsSet() {
			return f.GetCString(desc.NameOffset.GetAddress())
		}
	}
	return "", nil
}

// contextDescAddress resolves an indirect context descriptor pointer: the
// relative offset points at a GOT slot whose content is the real descriptor
// address.
func (f *File) contextDescAddress(addr uint64) (uint64, error) {
	if addr&1 == 0 {
		return addr, nil
	}
	addr &^= 1
	if err := f.checkFileData(addr, sizeOfInt64); err != nil {
		return 0, err
	}
	return f.GetPointerAtAddress(addr)
}

// boundContext returns a context named by the bind at addr, if there is one.
func (f *File) boundContext(addr uint64) *swift.TargetModuleContext {
	bind, err := f.GetBindName(addr)
	if err != nil {
		return &swift.TargetModuleContext{}
	}
	return &swift.TargetModuleContext{Name: bind}
}

// externalContext returns a context named by the bind or symbol at addr, if
// there is one.
func (f *File) externalContext(addr uint64) *swift.TargetModuleContext {
	name, _ := f.bindOrSymbolName(addr)
	return &swift.TargetModuleContext{Name: name}
}

func (f *File) swiftSymbolicName(addr uint64) (string, error) {
	if f.cr == nil {
		return "", fmt.Errorf("reader does not support ReadAtAddr for swift symbolic references")
	}
	reader := f.cr

	header := make([]byte, 8)
	if err := f.checkFileData(addr, uint64(len(header))); err != nil {
		return "", fmt.Errorf(
			"failed to read swift symbolic reference header at %#x: %w", addr, err)
	}
	n, err := reader.ReadAtAddr(header, addr)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("failed to read swift symbolic reference header at %#x: %w", addr, err)
	}
	if n < len(header) {
		return "", fmt.Errorf("swift symbolic reference header truncated at %#x", addr)
	}

	offset := int32(f.ByteOrder.Uint32(header[0:4]))
	flags := f.ByteOrder.Uint32(header[4:8])

	target := addr + uint64(int64(offset))
	if offset == 0 {
		target = addr + 8
	}
	if (offset < 0 && target > addr) || (offset >= 0 && target < addr) {
		return "", fmt.Errorf("swift symbolic reference target at %#x overflows", addr)
	}
	if err = f.checkFileData(target, 1); err == nil {
		var name string
		name, err = f.makeSymbolicMangledNameStringRef(target)
		if err == nil {
			return name, nil
		}
	}
	if fallback, fbErr := f.swiftFallbackSymbolicName(addr, target, offset, flags); fbErr == nil {
		return fallback, nil
	}
	return "", err
}

func isPrintableASCII(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

func (f *File) collectSwiftStrings(addr uint64, max int) ([]string, error) {
	if max <= 0 {
		return nil, io.EOF
	}
	// A string may use the full scan budget. Read one additional byte to
	// recognize its terminator without accepting an unterminated prefix.
	limit := f.fileDataSize(addr, uint64(max)+1)
	if limit == 0 {
		return nil, io.EOF
	}
	buf := make([]byte, limit)
	n, err := f.cr.ReadAtAddr(buf, addr)
	if err != nil && err != io.EOF {
		return nil, err
	}
	buf = buf[:n]

	var parts []string
	i := 0
	for i < len(buf) {
		for i < len(buf) && buf[i] == 0 {
			i++
		}
		if i >= len(buf) {
			break
		}
		j := i
		for j < len(buf) && buf[j] != 0 {
			j++
		}
		if j == len(buf) {
			break
		}
		if j > i {
			parts = append(parts, string(buf[i:j]))
		}
		i = j + 1
	}
	return parts, nil
}

func normalizeSwiftMangling(s string) string {
	switch {
	case strings.HasPrefix(s, "_$s"), strings.HasPrefix(s, "_T"):
		return s
	case strings.HasPrefix(s, "$s"):
		return "_" + s
	default:
		return s
	}
}

func swiftStringScore(s string) int {
	switch {
	case strings.HasPrefix(s, "_TtC"), strings.HasPrefix(s, "_TtV"), strings.HasPrefix(s, "_TtO"), strings.HasPrefix(s, "_TtP"):
		return 5
	case strings.HasPrefix(s, "_Tt"):
		return 4
	case strings.HasPrefix(s, "_$s"):
		return 1
	default:
		return 0
	}
}

func swiftAsciiScore(s string) int {
	score := 1
	if strings.Contains(s, ".") {
		score = 4
		if strings.ContainsAny(s, " \t") {
			score = 2
		}
	}
	return score
}

func selectSwiftString(parts []string, reverse bool) (string, bool) {
	var ordered []string
	if reverse {
		ordered = make([]string, len(parts))
		for i := range parts {
			ordered[i] = parts[len(parts)-1-i]
		}
	} else {
		ordered = append(ordered, parts...)
	}

	bestScore := -1
	best := ""
	update := func(candidate string, score int) {
		if len(candidate) == 0 {
			return
		}
		if score > bestScore || (score == bestScore && len(candidate) > len(best)) {
			bestScore = score
			best = candidate
		}
	}

	// prefer mangled tokens
	for _, part := range ordered {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "_T") || strings.HasPrefix(part, "$s") {
			normalized := normalizeSwiftMangling(part)
			update(normalized, swiftStringScore(normalized))
		}
	}

	// fall back to printable ASCII, still preferring the longest segment
	for _, part := range ordered {
		part = strings.TrimSpace(part)
		if len(part) == 0 {
			continue
		}
		if isPrintableASCII(part) {
			normalized := normalizeSwiftMangling(part)
			update(normalized, swiftAsciiScore(normalized))
		}
	}

	if len(best) > 0 {
		return best, true
	}

	return "", false
}

func selectSwiftStringFromJoined(parts []string) (string, bool) {
	if len(parts) == 0 {
		return "", false
	}
	joined := strings.Join(parts, "\x00")

	bestScore := -1
	best := ""
	update := func(candidate string, score int) {
		if len(candidate) == 0 {
			return
		}
		if score > bestScore || (score == bestScore && len(candidate) > len(best)) {
			bestScore = score
			best = candidate
		}
	}

	if idx := strings.Index(joined, "_T"); idx >= 0 {
		end := idx
		for end < len(joined) && joined[end] != 0 {
			end++
		}
		normalized := normalizeSwiftMangling(joined[idx:end])
		update(normalized, swiftStringScore(normalized))
	}
	if idx := strings.Index(joined, "$s"); idx >= 0 {
		end := idx
		for end < len(joined) && joined[end] != 0 {
			end++
		}
		normalized := normalizeSwiftMangling(joined[idx:end])
		update(normalized, swiftStringScore(normalized))
	}
	if found := strings.Contains(joined, "."); found {
		// handle ASCII forms like Module.Type
		parts := strings.Split(joined, "\x00")
		for _, part := range parts {
			trimmed := strings.TrimSpace(part)
			if isPrintableASCII(trimmed) {
				normalized := normalizeSwiftMangling(trimmed)
				update(normalized, swiftAsciiScore(normalized))
			}
		}
	}
	if len(best) > 0 {
		return best, true
	}
	return "", false
}

func (f *File) swiftFallbackSymbolicName(
	addr, target uint64, offset int32, flags uint32,
) (string, error) {
	const readLimit = 0x1000

	if offset != 0 {
		parts, err := f.collectSwiftStrings(target, readLimit)
		if err != nil {
			return "", err
		}
		if candidate, ok := selectSwiftString(parts, false); ok {
			return candidate, nil
		}
		return "", fmt.Errorf("swift relative string at %#x not printable", target)
	}

	if offset == 0 {
		if flags != 0 && flags != 1 {
			if flags&0xffff0000 != 0 {
				return "", fmt.Errorf("unexpected swift inline flags %#x", flags)
			}
		}
		parts, err := f.collectSwiftStrings(target, readLimit)
		if err == nil {
			if candidate, ok := selectSwiftString(parts, true); ok {
				return candidate, nil
			}
			if candidate, ok := selectSwiftString(parts, false); ok {
				return candidate, nil
			}
		}
	}

	parts, err := f.collectSwiftStrings(addr, readLimit)
	if err != nil {
		return "", err
	}
	if candidate, ok := selectSwiftString(parts, true); ok {
		return candidate, nil
	}
	if candidate, ok := selectSwiftString(parts, false); ok {
		return candidate, nil
	}
	if candidate, ok := selectSwiftStringFromJoined(parts); ok {
		return candidate, nil
	}
	return "", fmt.Errorf("swift metadata at %#x not printable", addr)
}

// ref: https://github.com/apple/swift/blob/main/lib/Demangling/Demangler.cpp (demangleSymbolicReference)
// ref: https://github.com/apple/swift/blob/main/docs/ABI/Mangling.rst#symbolic-references
func (f *File) makeSymbolicMangledNameStringRef(addr uint64) (string, error) {
	limit := int64(f.fileDataSize(addr, 1<<63-1))
	if limit == 0 {
		return "", fmt.Errorf(
			"%w: no file data at %#x", errSwiftSymbolicControlDataDecode, addr)
	}

	type lookup struct {
		Kind uint8
		Addr uint64
	}

	// var symbolic bool
	var rawKind uint8

	parseControlData := func() ([]any, error) {
		var curr int64
		var cstring string
		var elements []any

		seqData := make([]uint8, 1)
		if err := f.cr.SeekToAddr(addr); err != nil {
			return nil, fmt.Errorf("%w: failed to seek to swift symbolic mangled name control data addr: %w", errSwiftSymbolicControlDataDecode, err)
		}
		off, _ := f.cr.Seek(0, io.SeekCurrent)
		curr, _ = f.cr.Seek(0, io.SeekCurrent)
		reader := io.LimitReader(f.cr, limit)
		if _, err := reader.Read(seqData); err != nil {
			return nil, fmt.Errorf("%w: failed to read swift symbolic mangled name control data: %w", errSwiftSymbolicControlDataDecode, err)
		}

		for {
			if seqData[0] == 0xff {
				// skip 0xff as padding
			} else if seqData[0] == 0 {
				if len(cstring) > 0 {
					elements = append(elements, cstring)
					cstring = ""
				}
				break
			} else if seqData[0] >= 0x01 && seqData[0] <= 0x17 {
				if len(cstring) > 0 {
					elements = append(elements, cstring)
					cstring = ""
				}
				// symbolic = true
				rawKind = seqData[0]
				var reference int32
				if err := binary.Read(reader, f.ByteOrder, &reference); err != nil {
					return nil, fmt.Errorf("%w: failed to read swift symbolic reference: %w", errSwiftSymbolicControlDataDecode, err)
				}
				elements = append(elements, lookup{
					Kind: seqData[0],
					Addr: addr + uint64(curr-off) + uint64(1+int64(reference)),
				})
			} else if seqData[0] >= 0x18 && seqData[0] <= 0x1f {
				if len(cstring) > 0 {
					elements = append(elements, cstring)
					cstring = ""
				}
				// symbolic = true
				var reference uint64
				if err := binary.Read(reader, f.ByteOrder, &reference); err != nil {
					return nil, fmt.Errorf("%w: failed to read swift symbolic reference: %w", errSwiftSymbolicControlDataDecode, err)
				}
				elements = append(elements, lookup{
					Kind: seqData[0],
					Addr: uint64(reference),
				})
			} else {
				cstring += string(seqData[0])
			}

			curr, _ = f.cr.Seek(0, io.SeekCurrent)
			_, err := reader.Read(seqData)
			if err != nil {
				if err == io.EOF && f.customAddressReader {
					break
				}
				return nil, fmt.Errorf("%w: failed to read swift symbolic reference control data: %w", errSwiftSymbolicControlDataDecode, err)
			}
		}
		return elements, nil
	}

	parts, err := parseControlData()
	if err != nil {
		return "", fmt.Errorf("failed to parse control data: %w", err)
	}

	var isBoundGeneric bool
	var out []string

	for idx, part := range parts {
		switch part := part.(type) {
		case string:
			if len(parts) > 1 {
				// ref - https://github.com/apple/swift/blob/main/docs/ABI/Mangling.rst#types
				// bound-generic-type ::= type 'y' (type* '_')* type* retroactive-conformance* 'G'   // one type-list per nesting level of type
				// bound-generic-type ::= substitution
				if strings.HasSuffix(part, "y") { //&& idx == 0 {
					isBoundGeneric = true
					part = strings.TrimSuffix(part, "y")
				} else if part == "G" && idx == len(parts)-1 {
					continue // end of bound-generic-type
				} else if strings.HasPrefix(part, "y") && strings.HasSuffix(part, "G") {
					// part = fmt.Sprintf("<%s>", strings.TrimSuffix(strings.TrimPrefix(part, "y"), "G"))
					part = strings.TrimSuffix(strings.TrimPrefix(part, "y"), "G")
				} else if idx == len(parts)-1 { // last part
					part = strings.TrimSuffix(part, "G")
					if part == "G" {
						continue
					}
					part = strings.TrimPrefix(part, "_p") // I believe this just means that it's a protocol
					if (part == "Qz" || part == "Qy_" || part == "Qy0_") && len(out) == 2 {
						tmp := out[0]
						out[0] = out[1] + "." + tmp
						out = out[:1]
					}
				}
			}
			if part == "" {
				continue
			}
			if regexp.MustCompile("So[0-9]+").MatchString(part) {
				if strings.Contains(part, "OS_dispatch_queue") {
					out = append(out, "DispatchQueue")
				} else {
					out = append(out, "_$s"+part)
				}
			} else if regexp.MustCompile("^[0-9]+").MatchString(part) {
				// remove leading numbers
				for i, c := range part {
					if !unicode.IsNumber(c) {
						out = append(out, part[i:])
						break
					}
				}
			} else if strings.HasPrefix(part, "$s") {
				out = append(out, "_"+part)
			} else {
				if demangled, ok := swift.MangledType[part]; ok {
					out = append(out, demangled)
				} else if strings.HasPrefix(part, "s") {
					if demangled, ok := swift.MangledKnownTypeKind[part[1:]]; ok {
						out = append(out, demangled)
					}
				} else {
					if isBoundGeneric {
						out = append(out, []string{"_$s" + part, "->"}...)
						isBoundGeneric = false
					} else {
						out = append(out, "_$s"+part)
					}
				}
			}
		case lookup:
			switch part.Kind {
			case 0x01: // DIRECT symbolic reference to a context descriptor
				var name string
				if err := f.cr.SeekToAddr(part.Addr); err != nil {
					return "", fmt.Errorf("failed to seek to swift context descriptor: %v", err)
				}
				ctx, err := f.getContextDesc(part.Addr)
				if err != nil {
					return "", fmt.Errorf("failed to read indirect context descriptor: %v", err)
				}
				name = ctx.Name
				if len(ctx.Parent) > 0 {
					name = ctx.Parent + "." + name
				}
				// if symbolic {
				// 	name += "()"
				// }
				out = append(out, name)
			case 0x02: // symbolic reference to a context descriptor
				var name string
				ptr, err := f.GetPointerAtAddress(part.Addr)
				if err != nil {
					return "", fmt.Errorf("failed to get pointer for indirect context descriptor: %v", err)
				}
				if bind, err := f.GetBindName(ptr); err == nil {
					name = bind
				} else {
					if ptr == 0 {
						name, err = f.symbolLookup(addr)
						if err != nil {
							name = "(private)"
						}
					} else {
						if err := f.cr.SeekToAddr(ptr); err != nil {
							return "", fmt.Errorf("failed to seek to indirect context descriptor: %v", err)
						}
						ctx, err := f.getContextDesc(ptr)
						if err != nil {
							return "", fmt.Errorf("failed to read indirect context descriptor: %v", err)
						}
						name = ctx.Name
						if len(ctx.Parent) > 0 {
							name = ctx.Parent + "." + name
						}
					}
				}
				// if symbolic {
				// 	name += "()"
				// }
				out = append(out, name)
			case 0x09: // DIRECT symbolic reference to an accessor function, which can be executed in the process to get a pointer to the referenced entity.
				// AccessorFunctionReference
				out = append(out, fmt.Sprintf("(accessor function sub_%x)", part.Addr))
			case 0x0a: // DIRECT symbolic reference to a unique extended existential type shape.
				// UniqueExtendedExistentialTypeShape
				var name string
				if err := f.cr.SeekToAddr(part.Addr); err != nil {
					return "", fmt.Errorf("failed to seek to swift context descriptor: %v", err)
				}
				var extshape swift.TargetExtendedExistentialTypeShape
				if err := extshape.Read(f.cr, part.Addr); err != nil {
					return "", fmt.Errorf("failed to read swift context descriptor: %v", err)
				}
				name, err = f.GetCString(extshape.ExistentialType.GetAddress())
				if err != nil {
					return "", fmt.Errorf("failed to read swift context descriptor descriptor name: %v", err)
				}
				if regexp.MustCompile("^[0-9]+").MatchString(name) {
					name = "_$sl" + name
				}
				// if symbolic {
				// 	name += "()"
				// }
				out = append(out, name)
			case 0x0b: // DIRECT symbolic reference to a non-unique extended existential type shape.
				// NonUniqueExtendedExistentialTypeShape
				var name string
				if err := f.cr.SeekToAddr(part.Addr); err != nil {
					return "", fmt.Errorf("failed to seek to swift context descriptor: %v", err)
				}
				var nonUnique swift.TargetNonUniqueExtendedExistentialTypeShape
				if err := nonUnique.Read(f.cr, part.Addr); err != nil {
					return "", fmt.Errorf("failed to read swift context descriptor: %v", err)
				}
				name, err = f.GetCString(nonUnique.LocalCopy.ExistentialType.GetAddress())
				if err != nil {
					return "", fmt.Errorf("failed to read swift context descriptor descriptor name: %v", err)
				}
				if regexp.MustCompile("^[0-9]+").MatchString(name) {
					name = "_$sl" + name
				}
				// if symbolic {
				// 	name += "()"
				// }
				out = append(out, name)
			case 0x0c: // DIRECT symbolic reference to a objective C protocol ref.
				// ObjectiveCProtocol
				name, err := f.objcProtocolSymbolicName(part.Addr)
				if err != nil {
					name = fmt.Sprintf("(objc_protocol %#x)", part.Addr)
				}
				out = append(out, name)
				/* These are all currently reserved but unused. */
			case 0x03: // DIRECT to protocol conformance descriptor
				fallthrough
			case 0x04: // indirect to protocol conformance descriptor
				fallthrough
			case 0x05: // DIRECT to associated conformance descriptor
				fallthrough
			case 0x06: // DIRECT to associated conformance descriptor
				fallthrough
			case 0x07: // DIRECT to associated conformance access function
				fallthrough
			case 0x08: // indirect to associated conformance access function
				fallthrough
			default:
				return "", fmt.Errorf("%w control character %#x", errSwiftUnsupportedSymbolicReference, rawKind)
			}
		default:
			return "", fmt.Errorf("unexpected symbolic reference element type %#v", part)
		}
	}

	return strings.Join(out, " "), nil
}

func (f *File) demangleSwiftString(input string) string {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return input
	}
	if mapped, ok := swiftSpecialTypeTokens[trimmed]; ok {
		return mapped
	}
	if !f.swiftAutoDemangle {
		return trimmed
	}
	if out, err := swiftpkg.Demangle(trimmed); err == nil && out != "" {
		return out
	}
	return swiftpkg.NormalizeIdentifier(trimmed)
}

func (f *File) normalizeSwiftIdentifier(name string) string {
	if name == "" {
		return name
	}
	if !f.swiftAutoDemangle {
		return name
	}
	return swiftpkg.NormalizeIdentifier(name)
}

var swiftSpecialTypeTokens = map[string]string{
	"_$sXDXMT": "@thick Self.Type",
	"$sXDXMT":  "@thick Self.Type",
	"XDXMT":    "@thick Self.Type",
}
