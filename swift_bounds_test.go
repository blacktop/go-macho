package macho

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/swift"
)

const manyRecords = 1<<32 - 1

func littleEndianWords(words ...uint32) []byte {
	var data []byte
	for _, word := range words {
		data = binary.LittleEndian.AppendUint32(data, word)
	}
	return data
}

// onlyError drops the result of a File method.
func onlyError[T any](read func(*File) (T, error)) func(*File) error {
	return func(f *File) error {
		_, err := read(f)
		return err
	}
}

func TestSwiftSectionSizePastFile(t *testing.T) {
	for name, read := range map[string]func(*File) error{
		"__swift5_entry":   onlyError((*File).GetSwiftEntry),
		"__swift5_builtin": onlyError((*File).GetSwiftBuiltinTypes),
		"__swift5_reflstr": onlyError((*File).GetSwiftReflectionStrings),
		"__swift5_fieldmd": onlyError((*File).GetSwiftFields),
		"__swift5_assocty": onlyError((*File).GetSwiftAssociatedTypes),
		"__swift5_protos":  onlyError((*File).GetSwiftProtocols),
		"__swift5_proto":   onlyError((*File).GetSwiftProtocolConformances),
		"__swift5_capture": onlyError((*File).GetSwiftClosures),
		"__swift5_replace": onlyError((*File).GetSwiftDynamicReplacementInfo),
		"__swift5_replac2": onlyError((*File).GetSwiftDynamicReplacementInfoForOpaqueTypes),
		"__swift5_acfuncs": onlyError((*File).GetSwiftAccessibleFunctions),
		"__swift5_mpenum":  onlyError((*File).GetSwiftMultiPayloadEnums),
		"__swift5_types":   onlyError((*File).GetSwiftTypes),
		"__swift5_types2":  onlyError((*File).GetSwiftTypes),
		"__constg_swiftt":  onlyError((*File).GetSwiftColocateTypeDescriptors),
	} {
		t.Run(name, func(t *testing.T) {
			for _, size := range []uint64{1 << 40, 1<<64 - 1} {
				f := swiftSectionFixture(t, name, make([]byte, 8))
				f.Section("__TEXT", name).Size = size
				requireErrorContains(t, read(f),
					fmt.Sprintf("failed to read %#x bytes of __TEXT.%s data", size, name))
			}
		})
	}
}

// Each section holds one descriptor that declares more records than can follow it.
func TestSwiftRecordCountPastSection(t *testing.T) {
	for _, tc := range []struct {
		name, section string
		content       []byte
		read          func(*File) error
		want          string
	}{
		{"fields", "__swift5_fieldmd", littleEndianWords(0, 0, 12<<16, manyRecords, 0, 0),
			onlyError((*File).GetSwiftFields),
			"4294967295 records of at least 4 bytes do not fit the 8 bytes left"},
		{"associated types", "__swift5_assocty", littleEndianWords(0, 0, manyRecords, 8, 0),
			onlyError((*File).GetSwiftAssociatedTypes),
			"4294967295 records of at least 4 bytes do not fit the 4 bytes left"},
		{"captures", "__swift5_capture", littleEndianWords(manyRecords, 0, 0, 0),
			onlyError((*File).GetSwiftClosures),
			"4294967295 records of at least 4 bytes do not fit the 4 bytes left"},
		{"metadata sources", "__swift5_capture", littleEndianWords(0, manyRecords, 0, 0),
			onlyError((*File).GetSwiftClosures),
			"4294967295 records of at least 4 bytes do not fit the 4 bytes left"},
		{"enum words", "__swift5_mpenum", littleEndianWords(0, 0xffff<<16, 0),
			onlyError((*File).GetSwiftMultiPayloadEnums),
			"65535 words take 262140 bytes but the section has 8 left"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := swiftSectionFixture(t, tc.section, tc.content)
			requireErrorContains(t, tc.read(f), tc.want)
		})
	}
}

// eagerEOFReader returns io.EOF already with a read that ends at the end of the
// data, as an io.ReaderAt may do, less the last cut bytes of that read.
type eagerEOFReader struct {
	*bytes.Reader
	cut int
}

func (r eagerEOFReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.Reader.ReadAt(p, off)
	if err == nil && off+int64(n) == r.Size() {
		return n - r.cut, io.EOF
	}
	return n, err
}

// The larger section is read in two parts.
func TestSwiftSectionAtEOF(t *testing.T) {
	const offset, tail = 0x1000, "one\x00two\x00"
	for _, padding := range []int{0, 10 << 20} {
		size := uint64(padding + len(tail))
		section := types.Section64{Addr: offset, Size: size, Offset: offset}
		copy(section.Name[:], "__swift5_reflstr")
		copy(section.Seg[:], "__TEXT")
		data, _ := machOImage(t, types.FileHeader{Type: types.MH_EXECUTE}, offset+padding,
			segment64("__TEXT", 0, offset+size, 0, offset+size, 1), section)
		data = append(data, tail...)

		read := func(cut int) (map[uint64]string, error) {
			f, err := NewFile(eagerEOFReader{bytes.NewReader(data), cut})
			if err != nil {
				t.Fatal(err)
			}
			return f.GetSwiftReflectionStrings()
		}
		first := offset + uint64(padding)
		want := map[uint64]string{first: "one", first + 4: "two"}
		if got, err := read(0); err != nil || !maps.Equal(got, want) {
			t.Errorf("%#x bytes: strings = %v, err = %v, want %v", size, got, err, want)
		}
		if got, err := read(1); !errors.Is(err, io.EOF) {
			t.Errorf("%#x bytes, last one missing: strings = %v, err = %v, want %v",
				size, got, err, io.EOF)
		}
	}
}

func testSwiftCursor(words ...uint32) swiftCursor {
	return newSwiftCursor(bytes.NewReader(littleEndianWords(words...)), 0x1000)
}

// These counts are in the parts that follow a protocol or type descriptor.
func TestSwiftDescriptorCountPastData(t *testing.T) {
	f := &File{FileTOC: FileTOC{ByteOrder: binary.LittleEndian}}
	kindSpecific := func(flags uint32) swift.ContextDescriptorFlags {
		return swift.ContextDescriptorFlags(flags << 16)
	}
	class := func(flags uint32, words ...uint32) error {
		var class swift.Class
		class.Flags = kindSpecific(flags)
		if !class.Flags.KindSpecific().HasCanonicalMetadataPrespecializations() {
			return f.readClassMethods(testSwiftCursor(words...), &class)
		}
		return f.readClassPrespecializations(testSwiftCursor(words...), &class)
	}
	for name, err := range map[string]error{
		"vtable":             class(1<<15, 0, manyRecords, 0),
		"override table":     class(1<<14, manyRecords, 0),
		"canonical metadata": class(1<<3, manyRecords, 0),
		"signature requirements": func() error {
			var prot swift.Protocol
			prot.NumRequirementsInSignature = manyRecords
			return readProtocolRequirements(testSwiftCursor(0), &prot)
		}(),
		"requirements": func() error {
			var prot swift.Protocol
			prot.NumRequirements = manyRecords
			return readProtocolRequirements(testSwiftCursor(0), &prot)
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			requireErrorContains(t, err,
				"4294967295 records of at least 4 bytes do not fit the 4 bytes left")
		})
	}
}

// A count that passes the first check still stops at the end of the data.
func TestSwiftRecordsCutShort(t *testing.T) {
	c := testSwiftCursor(make([]uint32, 6)...) // two field records
	records, err := readSwiftRecords[swift.FieldRecord](c, 2)
	if err != nil || len(records) != 2 || c.addr() != 0x1018 {
		t.Fatalf("records = %+v, err = %v, address = %#x", records, err, c.addr())
	}
	_, err = readSwiftRecords[swift.FieldRecord](testSwiftCursor(make([]uint32, 6)...), 3)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v, want %v", err, io.EOF)
	}
	requireErrorContains(t, err, "record 2 of 3")
}
