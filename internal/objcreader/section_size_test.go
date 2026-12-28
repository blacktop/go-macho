package objcreader_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/objc"
)

// objcSectionReads has every method that reads a whole section.
var objcSectionReads = []struct {
	seg, name string
	read      func(*macho.File) error
}{
	{"__TEXT", "__objc_classname",
		func(f *macho.File) error { return callNoArg(f.GetObjCClassNames) }},
	{"__TEXT", "__objc_methname",
		func(f *macho.File) error { return callNoArg(f.GetObjCMethodNames) }},
	{"__TEXT", "__objc_methlist",
		func(f *macho.File) error { return callNoArg(f.GetObjCMethodLists) }},
	{"__TEXT", "__objc_intobj",
		func(f *macho.File) error { return callNoArg(f.GetObjCIntegerObjects) }},
	{"__TEXT", "__objc_stubs", func(f *macho.File) error {
		_, err := f.GetObjCStubs(func(uint64, []byte) (map[uint64]*objc.Stub, error) {
			return nil, nil
		})
		return err
	}},
	{"__DATA", "__objc_imageinfo",
		func(f *macho.File) error { return callNoArg(f.GetObjCImageInfo) }},
	{"__DATA", "__objc_classlist",
		func(f *macho.File) error { return callNoArg(f.GetObjCClasses) }},
	{"__DATA", "__objc_nlclslist",
		func(f *macho.File) error { return callNoArg(f.GetObjCNonLazyClasses) }},
	{"__DATA", "__objc_catlist",
		func(f *macho.File) error { return callNoArg(f.GetObjCCategories) }},
	{"__DATA", "__cfstring",
		func(f *macho.File) error { return callNoArg(f.GetCFStrings) }},
}

// No memory can be allocated for the size that these sections declare.
func TestObjCSectionSizePastFile(t *testing.T) {
	for _, tc := range objcSectionReads {
		for _, size := range []uint64{0x101, 1 << 40, 1 << 62, 1<<63 - 1, 1 << 63, 1<<64 - 1} {
			data := make([]byte, 0x200)
			f := newObjCTestFile(t, data, objcSection(tc.seg, tc.name))
			f.Sections[0].Addr, f.Sections[0].Size = 0x100, size
			f = reopenFixture(t, f, data, macho.FileConfig{
				CacheReader: identityReader(data),
				VMAddrConverter: types.VMAddrConverter{
					VMAddr2Offet: func(addr uint64) (uint64, error) { return addr, nil },
				},
			})
			want := "failed to read " + tc.seg + "." + tc.name + " data"
			if err := tc.read(f); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("size %#x: got %v; want %s", size, err, want)
			}
		}
	}
}

// An empty section can start where its segment ends, which is not an address of
// the segment. Its own header need not name the segment.
func TestEmptyObjCSectionAtSegmentEnd(t *testing.T) {
	const size = 0x200
	for _, tc := range objcSectionReads {
		for _, header := range []string{tc.seg, "__OTHER"} {
			f := newObjCTestFile(t, make([]byte, size), objcSection(tc.seg, tc.name))
			seg := f.Segment(tc.seg)
			seg.Memsz, seg.Filesz, seg.Nsect = size, size, 1
			f.Sections[0].Seg, f.Sections[0].Addr = header, size
			if _, err := f.GetOffset(size); err == nil {
				t.Fatal("the section is at an address of the segment")
			}
			err := tc.read(f)
			if tc.name == "__objc_imageinfo" { // it has one record, not a list of them
				if err == nil {
					t.Errorf("%s in %s: no error for a missing record", tc.name, header)
				}
			} else if err != nil {
				t.Errorf("%s in %s: %v", tc.name, header, err)
			}
		}
	}
}

func TestObjCStringPools(t *testing.T) {
	data := make([]byte, 0x200)
	copy(data[0x100:], "one\x00\x00tw\xff\x00three\x00cut")
	f := newObjCTestFile(t, data, objcSection("__TEXT", "__objc_classname"),
		objcSection("__TEXT", "__objc_methname"))
	for _, sec := range f.Sections {
		sec.Addr, sec.Size = 0x100, 18
	}
	f = reopenFixture(t, f, data, macho.FileConfig{CacheReader: identityReader(data)})
	for _, read := range []func() (map[uint64]string, error){
		f.GetObjCClassNames, f.GetObjCMethodNames,
	} {
		got, err := read()
		if err != nil || len(got) != 2 || got[0x100] != "one" || got[0x109] != "three" {
			t.Errorf("got %q, %v", got, err)
		}
	}
}

func TestGetCFStringsLiteralSectionPastFile(t *testing.T) {
	for _, size := range []uint64{1 << 62, 1<<64 - 1} {
		f, _ := newCStringSectionFile(t)
		want, err := f.GetCFStrings()
		if err != nil {
			t.Fatal(err)
		}
		f.Sections[0].Size = size
		got, err := f.GetCFStrings()
		if err != nil || len(got) != len(want) {
			t.Fatalf("size %#x: got %d strings, %v", size, len(got), err)
		}
		for i := range got {
			if got[i].Name != want[i].Name {
				t.Errorf("size %#x: got %q, want %q", size, got[i].Name, want[i].Name)
			}
		}
	}
}

// shortReader does not report that it read less than it was asked for.
type shortReader struct{ types.MachoReader }

func (r shortReader) ReadAtAddr(p []byte, addr uint64) (int, error) {
	n, _ := r.MachoReader.ReadAtAddr(p, addr)
	return n, nil
}

func TestGetCFStringsShortSectionRead(t *testing.T) {
	f, data := newCStringSectionFile(t)
	f = reopenFixture(t, f, data, macho.FileConfig{CacheReader: shortReader{identityReader(data)}})
	f.Sections[0].Size = 0x1000
	// Zeros that were not read must not end a string.
	copy(data[0x3fc:], "tail")
	f.ByteOrder.PutUint64(data[0x210:], 0x3fc)
	if got, err := f.GetCFStrings(); err == nil {
		t.Fatalf("got %q for a string without a terminator", got[0].Name)
	}
}

// The last fields of the protocol record at 0x14a0 end the file.
func TestObjCRecordAtEOF(t *testing.T) {
	const size = 96
	broken := errors.New("broken")
	for _, tc := range []struct {
		cut  int
		err  error
		want string
	}{
		{0, nil, ""},
		{0, io.EOF, ""},
		{0, broken, "failed to read protocol_t: broken"},
		{1, io.EOF, "failed to read protocol_t: EOF"},
		{1, nil, "failed to read protocol_t: unexpected EOF"},
		{1, broken, "failed to read protocol_t: broken"},
	} {
		data := protocolBoundsFixture(t, 0x14a0, size, 0)[:0x4a0+size]
		f, err := macho.NewFile(endReader{bytes.NewReader(data), tc.cut, tc.err})
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == "" {
			if got := onlyProtocol(t, f); got.Name != "ReferencedProtocol" {
				t.Errorf("read with %v: got %v", tc.err, got)
			}
			continue
		}
		err = callNoArg(f.GetObjCProtocols)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("read cut by %d with %v: got %v, want %s", tc.cut, tc.err, err, tc.want)
		}
	}
}
