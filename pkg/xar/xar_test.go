package xar

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"testing"
)

const signatureXML = `<signature style="RSA"><offset>%d</offset><size>%d</size>` +
	`<KeyInfo><X509Data><X509Certificate>AA==</X509Certificate></X509Data></KeyInfo></signature>`

// testArchive returns an archive with one file, "hello", behind the TOC checksum.
func testArchive(t *testing.T, checksumOffset, checksumSize int64, signature string) []byte {
	t.Helper()
	toc := fmt.Sprintf(`<xar><toc><checksum style="sha1"><offset>%d</offset><size>%d</size>`+
		`</checksum>%s<file id="1"><name>hello</name><type>file</type><data><length>5</length>`+
		`<offset>20</offset><size>5</size><encoding style="application/octet-stream"/>`+
		`<archived-checksum style="sha1">%x</archived-checksum>`+
		`<extracted-checksum style="sha1"></extracted-checksum></data></file></toc></xar>`,
		checksumOffset, checksumSize, signature, sha1.Sum([]byte("hello")))
	var compressed bytes.Buffer
	w := zlib.NewWriter(&compressed)
	if _, err := io.WriteString(w, toc); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	order := binary.BigEndian
	data := order.AppendUint32(nil, xarHeaderMagic)
	data = order.AppendUint16(data, xarHeaderSize)
	data = order.AppendUint16(data, xarVersion)
	data = order.AppendUint64(data, uint64(compressed.Len()))
	data = order.AppendUint64(data, uint64(len(toc)))
	data = order.AppendUint32(data, xarChecksumKindSHA1)
	data = append(data, compressed.Bytes()...)
	sum := sha1.Sum(compressed.Bytes())
	return append(append(data, sum[:]...), "hello"...)
}

func openTestArchive(data []byte) (*Reader, error) {
	return NewReader(bytes.NewReader(data), int64(len(data)))
}

func requireErrorContains(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

func TestReadArchive(t *testing.T) {
	r, err := openTestArchive(testArchive(t, 0, sha1.Size, ""))
	if err != nil {
		t.Fatal(err)
	}
	if r.SignatureError != nil {
		t.Errorf("signature error = %v", r.SignatureError)
	}
	checkTestFile(t, r.Files[1])
}

func checkTestFile(t *testing.T, file *File) {
	t.Helper()
	if file == nil || file.Name != "hello" || !file.VerifyChecksum() {
		t.Fatalf("file = %+v", file)
	}
	content, err := file.Open()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(content); err != nil || string(got) != "hello" {
		t.Fatalf("content = %q, %v", got, err)
	}
}

func TestTOCLengthPastArchive(t *testing.T) {
	data := testArchive(t, 0, sha1.Size, "")
	left := uint64(len(data) - xarHeaderSize)
	for _, length := range []uint64{left + 1, 1 << 40, 1 << 63, 1<<64 - 1} {
		binary.BigEndian.PutUint64(data[8:], length)
		_, err := openTestArchive(data)
		requireErrorContains(t, err, fmt.Sprintf(
			"xar: TOC length %d exceeds the %d bytes after the header", length, left))
	}
}

// heapRangeTests are offsets and sizes outside the 25-byte heap of testArchive.
var heapRangeTests = []struct {
	offset, size int64
	want         string
}{
	{0, 26, "size 26 is outside the 25 bytes left in the heap"},
	{20, 6, "size 6 is outside the 5 bytes left in the heap"},
	{0, 1<<63 - 1, "size 9223372036854775807 is outside the 25 bytes left in the heap"},
	{0, -1, "size -1 is outside the 25 bytes left in the heap"},
	{26, 0, "offset 26 is outside the 25-byte heap"},
	{-1, 20, "offset -1 is outside the 25-byte heap"},
	{1<<63 - 1, 20, "offset 9223372036854775807 is outside the 25-byte heap"},
}

func TestTOCChecksumOutsideHeap(t *testing.T) {
	for _, tc := range heapRangeTests {
		_, err := openTestArchive(testArchive(t, tc.offset, tc.size, ""))
		requireErrorContains(t, err, "xar: TOC checksum "+tc.want)
	}
}

func TestSignatureOutsideHeap(t *testing.T) {
	for _, tc := range heapRangeTests {
		signature := fmt.Sprintf(signatureXML, tc.offset, tc.size)
		r, err := openTestArchive(testArchive(t, 0, sha1.Size, signature))
		if err != nil {
			t.Fatal(err)
		}
		requireErrorContains(t, r.SignatureError, "xar: signature "+tc.want)
	}
}
