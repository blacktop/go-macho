package xar

import (
	"bytes"
	"compress/zlib"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"
)

const (
	signatureXML = `<signature style="%s"><offset>%d</offset><size>%d</size>` +
		`<KeyInfo><X509Data>%s</X509Data></KeyInfo></signature>`
	certificateXML = `<X509Certificate>%s</X509Certificate>`
)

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
	if r.HasSignature() {
		t.Error("HasSignature() = true for an unsigned archive")
	}
	if r.ValidSignature() {
		t.Error("ValidSignature() = true for an unsigned archive")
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
		signature := fmt.Sprintf(signatureXML, "RSA", tc.offset, tc.size,
			fmt.Sprintf(certificateXML, "AA=="))
		r, err := openTestArchive(testArchive(t, 0, sha1.Size, signature))
		if err != nil {
			t.Fatal(err)
		}
		requireErrorContains(t, r.SignatureError, "xar: signature "+tc.want)
		if r.ValidSignature() {
			t.Errorf("ValidSignature() = true with signature error %v", r.SignatureError)
		}
	}
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// newCertificate returns a CA certificate for key. It is self-signed if parent is nil.
func newCertificate(
	t *testing.T, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer,
) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "xar test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if parent == nil {
		parent, parentKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// signedArchive returns a testArchive with the TOC checksum signed by key. The
// signature is the last item in the archive.
func signedArchive(
	t *testing.T, key *rsa.PrivateKey, style string, certs ...*x509.Certificate,
) []byte {
	t.Helper()
	var encoded strings.Builder
	for _, cert := range certs {
		fmt.Fprintf(&encoded, certificateXML, base64.StdEncoding.EncodeToString(cert.Raw))
	}
	const heapSize = sha1.Size + len("hello")
	data := testArchive(t, 0, sha1.Size, fmt.Sprintf(signatureXML,
		style, heapSize, key.Size(), encoded.String()))
	checksum := data[len(data)-heapSize:][:sha1.Size]
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA1, checksum)
	if err != nil {
		t.Fatal(err)
	}
	return append(data, signature...)
}

func TestSignature(t *testing.T) {
	key, issuerKey := newRSAKey(t), newRSAKey(t)
	selfSigned := newCertificate(t, key, nil, nil)
	issuer := newCertificate(t, issuerKey, nil, nil)
	leaf := newCertificate(t, key, issuer, issuerKey)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecCert := newCertificate(t, ecKey, nil, nil)
	corrupt := signedArchive(t, key, "RSA", selfSigned)
	corrupt[len(corrupt)-1] ^= 1

	for _, tc := range []struct {
		name         string
		data         []byte
		hasSignature bool
		wantErr      error
	}{
		{"self-signed", signedArchive(t, key, "RSA", selfSigned), true, nil},
		{"chain", signedArchive(t, key, "RSA", leaf, issuer), true, nil},
		{"corrupt signature", corrupt, true, rsa.ErrVerification},
		{"other signer", signedArchive(t, issuerKey, "RSA", selfSigned), true, rsa.ErrVerification},
		{"broken chain", signedArchive(t, key, "RSA", selfSigned, issuer), true,
			rsa.ErrVerification},
		{"no certificates", signedArchive(t, key, "RSA"), false, ErrNoCertificates},
		{"unsupported style", signedArchive(t, key, "CMS", selfSigned), true,
			ErrCertificateTypeUnsupported},
		{"key type mismatch", signedArchive(t, key, "RSA", ecCert), true,
			ErrCertificateTypeMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := openTestArchive(tc.data)
			if err != nil {
				t.Fatal(err)
			}
			if !errors.Is(r.SignatureError, tc.wantErr) {
				t.Errorf("SignatureError = %v, want %v", r.SignatureError, tc.wantErr)
			}
			if got := r.HasSignature(); got != tc.hasSignature {
				t.Errorf("HasSignature() = %t, want %t", got, tc.hasSignature)
			}
			if got, want := r.ValidSignature(), tc.wantErr == nil; got != want {
				t.Errorf("ValidSignature() = %t, want %t", got, want)
			}
		})
	}
}
