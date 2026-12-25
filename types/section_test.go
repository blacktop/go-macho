package types

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"testing"
)

func testSection(name string, size uint64, data []byte) *Section {
	s := &Section{SectionHeader: SectionHeader{Seg: "__DWARF", Name: name, Size: size}}
	r := bytes.NewReader(data)
	s.SetReaders(r, io.NewSectionReader(r, 0, int64(size)))
	return s
}

func compressedSectionData(t *testing.T, content []byte, declared uint64) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("ZLIB")
	buf.Write(binary.BigEndian.AppendUint64(nil, declared))
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestSectionUncompressedData(t *testing.T) {
	content := []byte{7} // shorter than its compressed form
	compressed := compressedSectionData(t, content, 1)
	for _, tc := range []struct {
		name, section string
		data, want    []byte
	}{
		{"compressed", "__zdebug_info", compressed, content},
		{"no header", "__zdebug_info", []byte("not compressed"), []byte("not compressed")},
		{"shorter than header", "__zdebug_info", []byte("ZLIB"), []byte("ZLIB")},
		{"plain section", "__debug_info", compressed, compressed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testSection(tc.section, uint64(len(tc.data)), tc.data)
			got, err := s.UncompressedData()
			if err != nil || !bytes.Equal(got, tc.want) {
				t.Fatalf("data = %q, err = %v, want %q", got, err, tc.want)
			}
			put := make([]byte, s.UncompressedSize())
			s.PutUncompressedData(put)
			if !bytes.Equal(put, tc.want) {
				t.Fatalf("put %q, want %q", put, tc.want)
			}
		})
	}
}

func TestSectionMalformedDataDoesNotPanic(t *testing.T) {
	short := compressedSectionData(t, []byte("abc"), 8)
	badStream := append([]byte("ZLIB\x00\x00\x00\x00\x00\x00\x00\x08"), "not zlib"...)
	for _, tc := range []struct {
		name string
		size uint64
		data []byte
	}{
		{"unreadable header", 12, nil},
		{"section past the file", 64, short},
		{"bad stream", uint64(len(badStream)), badStream},
		{"declared size too large", uint64(len(short)), short},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testSection("__zdebug_info", tc.size, tc.data)
			if data, err := s.UncompressedData(); err == nil {
				t.Fatalf("data = %q, want an error", data)
			}
			b := make([]byte, max(s.UncompressedSize(), s.Size))
			s.PutUncompressedData(b)
			if !bytes.Equal(b, make([]byte, len(b))) {
				t.Fatalf("malformed section changed the buffer to %q", b)
			}
		})
	}

	b := make([]byte, 8)
	testSection("__text", 8, []byte("abc")).PutData(b)
	if !bytes.Equal(b, make([]byte, 8)) {
		t.Fatalf("unreadable section changed the buffer to %q", b)
	}
}

func TestSectionInexactStream(t *testing.T) {
	content := bytes.Repeat([]byte("x"), 100)
	sentinel := bytes.Repeat([]byte{0xcc}, len(content))
	intact := compressedSectionData(t, content, 100)
	short := compressedSectionData(t, content, 2)
	empty := compressedSectionData(t, content, 0)
	badChecksum := bytes.Clone(intact)
	badChecksum[len(badChecksum)-1] ^= 1
	for _, tc := range []struct {
		name               string
		section, data, put []byte
		err                string
	}{
		{"intact", intact, content, content, "<nil>"},
		{"flipped checksum bit", badChecksum, nil, sentinel, "invalid checksum"},
		{"truncated trailer", intact[:len(intact)-1], nil, sentinel, "unexpected EOF"},
		{"declared size too small", short, nil, sentinel, "more data"},
		{"declared size zero", empty, nil, sentinel, "more data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testSection("__zdebug_info", uint64(len(tc.section)), tc.section)
			got, err := s.UncompressedData()
			if !bytes.Equal(got, tc.data) || !strings.Contains(fmt.Sprint(err), tc.err) {
				t.Errorf("data = %q, err = %v, want %q, %s", got, err, tc.data, tc.err)
			}
			put := bytes.Clone(sentinel)
			s.PutUncompressedData(put)
			if !bytes.Equal(put, tc.put) {
				t.Errorf("put %q, want %q", put, tc.put)
			}
		})
	}
}
