// Copyright (c) 2011 Mikkel Krautz <mikkel@krautz.dk>
// The use of this source code is goverened by a BSD-style
// license that can be found in the LICENSE-file.

// Package xar provides for reading and writing XAR archives.
package xar

import (
	"bytes"
	"compress/bzip2"
	"compress/zlib"
	"crypto"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/blacktop/go-macho/internal/saferio"
)

var (
	ErrBadMagic      = errors.New("xar: bad magic")
	ErrBadVersion    = errors.New("xar: bad version")
	ErrBadHeaderSize = errors.New("xar: bad header size")

	ErrNoTOCChecksum        = errors.New("xar: no TOC checksum info in TOC")
	ErrChecksumUnsupported  = errors.New("xar: unsupported checksum type")
	ErrChecksumTypeMismatch = errors.New("xar: header and toc checksum type mismatch")
	ErrChecksumMismatch     = errors.New("xar: checksum mismatch")

	ErrNoCertificates             = errors.New("xar: no certificates stored in xar")
	ErrCertificateTypeMismatch    = errors.New("xar: certificate type and public key type mismatch")
	ErrCertificateTypeUnsupported = errors.New("xar: unsupported certificate type")

	ErrFileNoData              = errors.New("xar: file has no data")
	ErrFileEncodingUnsupported = errors.New("xar: unsupported file encoding")
)

const (
	xarHeaderMagic = 0x78617221 // 'xar!'
	xarVersion     = 1
	xarHeaderSize  = 28
)

type xarHeader struct {
	magic         uint32
	size          uint16
	version       uint16
	toc_len_zlib  uint64
	toc_len_plain uint64
	checksum_kind uint32
}

const (
	xarChecksumKindNone = iota
	xarChecksumKindSHA1
	xarChecksumKindMD5
)

type FileType int

const (
	FileTypeFile FileType = iota
	FileTypeDirectory
	FileTypeSymlink
	FileTypeFifo
	FileTypeCharDevice
	FileTypeBlockDevice
	FileTypeSocket
)

type FileChecksumKind int

const (
	FileChecksumKindSHA1 FileChecksumKind = iota
	FileChecksumKindMD5
)

type FileInfo struct {
	DeviceNo uint64
	Mode     uint32
	Inode    uint64
	Uid      int
	User     string
	Gid      int
	Group    string
	Atime    int64
	Mtime    int64
	Ctime    int64
}

type FileChecksum struct {
	Kind FileChecksumKind
	Sum  []byte
}

type File struct {
	Type FileType
	Info FileInfo
	Id   uint64
	Name string

	EncodingMimetype   string
	CompressedChecksum FileChecksum
	ExtractedChecksum  FileChecksum
	// The size of the archived file (the size of the file after decompressing)
	Size int64

	offset int64
	length int64
	heap   io.ReaderAt
}

type Reader struct {
	Files map[uint64]*File

	Certificates          []*x509.Certificate
	SignatureCreationTime int64
	SignatureError        error

	xar        io.ReaderAt
	root       *xmlXar
	size       int64
	heapOffset int64
}

// A ReadCloser is a [Reader] that must be closed when no longer needed.
type ReadCloser struct {
	f *os.File
	Reader
}

// Open will open the XAR file specified by name and return a Reader.
func Open(name string) (*ReadCloser, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	rc := new(ReadCloser)
	rc.f = f
	r, err := NewReader(f, fi.Size())
	if err != nil {
		f.Close()
		return nil, err
	}
	rc.Reader = *r
	return rc, nil
}

func (r *ReadCloser) Close() error {
	if r.f != nil {
		return r.f.Close()
	}
	return nil
}

// NewReader returns a new reader reading from r, which is assumed to have the given size in bytes.
func NewReader(r io.ReaderAt, size int64) (*Reader, error) {
	xr := &Reader{
		Files: make(map[uint64]*File),
		xar:   r,
		size:  size,
	}
	xh, err := xr.readHeader()
	if err != nil {
		return nil, err
	}
	ztoc, err := xr.readTOC(xh.toc_len_zlib)
	if err != nil {
		return nil, err
	}
	calcedsum, err := xr.verifyTOC(ztoc, xh.checksum_kind)
	if err != nil {
		return nil, err
	}

	// Ignore error. The method automatically sets xr.SignatureError with
	// the returned error.
	_ = xr.readAndVerifySignature(xr.root, xh.checksum_kind, calcedsum)

	// Add files to Reader
	for _, xmlFile := range xr.root.Toc.File {
		err := xr.readXmlFileTree(xmlFile, "")
		if err != nil {
			return nil, err
		}
	}

	return xr, nil
}

func (r *Reader) readHeader() (*xarHeader, error) {
	hdr := make([]byte, xarHeaderSize)
	if _, err := r.xar.ReadAt(hdr, 0); err != nil {
		return nil, err
	}
	xh := &xarHeader{
		magic:         binary.BigEndian.Uint32(hdr[0:4]),
		size:          binary.BigEndian.Uint16(hdr[4:6]),
		version:       binary.BigEndian.Uint16(hdr[6:8]),
		toc_len_zlib:  binary.BigEndian.Uint64(hdr[8:16]),
		toc_len_plain: binary.BigEndian.Uint64(hdr[16:24]),
		checksum_kind: binary.BigEndian.Uint32(hdr[24:28]),
	}
	switch {
	case xh.magic != xarHeaderMagic:
		return nil, ErrBadMagic
	case xh.version != xarVersion:
		return nil, ErrBadVersion
	case xh.size != xarHeaderSize:
		return nil, ErrBadHeaderSize
	}
	return xh, nil
}

// readTOC decodes the table of contents, which follows the header, and returns
// its compressed bytes. The heap starts after them.
func (r *Reader) readTOC(length uint64) ([]byte, error) {
	if left := max(r.size-xarHeaderSize, 0); length > uint64(left) {
		return nil, fmt.Errorf("xar: TOC length %d exceeds the %d bytes after the header",
			length, left)
	}
	ztoc, err := saferio.ReadDataAt(r.xar, length, xarHeaderSize)
	if err != nil {
		return nil, err
	}
	zr, err := zlib.NewReader(bytes.NewReader(ztoc))
	if err != nil {
		return nil, err
	}
	r.root = &xmlXar{}
	decoder := xml.NewDecoder(zr)
	decoder.Strict = false
	if err := decoder.Decode(r.root); err != nil {
		return nil, err
	}
	r.heapOffset = xarHeaderSize + int64(length)
	return ztoc, nil
}

// readHeap reads the size bytes at offset in the heap.
func (r *Reader) readHeap(name string, offset, size int64) ([]byte, error) {
	heapSize := r.size - r.heapOffset
	if offset < 0 || offset > heapSize {
		return nil, fmt.Errorf("xar: %s offset %d is outside the %d-byte heap",
			name, offset, heapSize)
	}
	if size < 0 || size > heapSize-offset {
		return nil, fmt.Errorf("xar: %s size %d is outside the %d bytes left in the heap",
			name, size, heapSize-offset)
	}
	return saferio.ReadDataAt(r.xar, uint64(size), r.heapOffset+offset)
}

// verifyTOC compares the checksum of the compressed TOC with the one stored in
// the heap, and returns it.
func (r *Reader) verifyTOC(ztoc []byte, checksumKind uint32) ([]byte, error) {
	checksum := r.root.Toc.Checksum
	if checksum == nil {
		return nil, ErrNoTOCChecksum
	}
	storedsum, err := r.readHeap("TOC checksum", checksum.Offset, checksum.Size)
	if err != nil {
		return nil, err
	}

	var hasher hash.Hash
	var style string
	switch checksumKind {
	case xarChecksumKindSHA1:
		hasher, style = sha1.New(), "sha1"
	case xarChecksumKindMD5:
		hasher, style = md5.New(), "md5"
	default:
		return nil, ErrChecksumUnsupported
	}
	if checksum.Style != style {
		return nil, ErrChecksumTypeMismatch
	}

	hasher.Write(ztoc)
	calcedsum := hasher.Sum(nil)
	if !bytes.Equal(calcedsum, storedsum) {
		return nil, ErrChecksumMismatch
	}
	return calcedsum, nil
}

func (r *Reader) Subdoc() xmlSubdoc {
	return r.root.Subdoc
}

func (r *Reader) TOC() xmlToc {
	return r.root.Toc
}

// Reads signature information from the xmlXar element into
// the Reader. Also attempts to verify any signatures found.
func (r *Reader) readAndVerifySignature(
	root *xmlXar, checksumKind uint32, checksum []byte,
) (err error) {
	defer func() {
		r.SignatureError = err
	}()

	// Check if there's a signature ...
	r.SignatureCreationTime = root.Toc.SignatureCreationTime
	xmlSig := root.Toc.Signature
	if xmlSig == nil {
		return nil
	}
	if len(xmlSig.Certificates) == 0 {
		return ErrNoCertificates
	}
	signature, err := r.readHeap("signature", xmlSig.Offset, xmlSig.Size)
	if err != nil {
		return err
	}
	if err := r.readCertificates(xmlSig.Certificates); err != nil {
		return err
	}

	if xmlSig.Style != "RSA" {
		return ErrCertificateTypeUnsupported
	}
	pubkey, ok := r.Certificates[0].PublicKey.(*rsa.PublicKey)
	if !ok {
		return ErrCertificateTypeMismatch
	}
	// NewReader refuses the other kinds of checksum.
	sighash := crypto.SHA1
	if checksumKind == xarChecksumKindMD5 {
		sighash = crypto.MD5
	}
	return rsa.VerifyPKCS1v15(pubkey, sighash, checksum, signature)
}

// readCertificates decodes the base64 certificates and verifies that each one
// is signed by the next.
func (r *Reader) readCertificates(encoded []string) error {
	for _, cb64 := range encoded {
		cder, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(cb64, "\n", ""))
		if err != nil {
			return err
		}
		cert, err := x509.ParseCertificate(cder)
		if err != nil {
			return err
		}
		r.Certificates = append(r.Certificates, cert)
	}

	// Verify validity of chain
	for i := 1; i < len(r.Certificates); i++ {
		if err := r.Certificates[i-1].CheckSignatureFrom(r.Certificates[i]); err != nil {
			return err
		}
	}
	return nil
}

// HasSignature reports whether the archive has a signature with at least one
// certificate that could be parsed, so Certificates is not empty. It does not
// report whether the signature is valid; see [Reader.ValidSignature].
//
// It returns false both for an unsigned archive, where SignatureError is nil,
// and for one whose signature could not be read as far as its first
// certificate, where SignatureError holds the cause.
func (r *Reader) HasSignature() bool {
	return len(r.Certificates) > 0
}

// ValidSignature reports whether the archive has a signature and that signature
// was successfully verified. It returns false for an unsigned archive, where
// HasSignature returns false and SignatureError is nil. If the archive has a
// signature that is not valid, SignatureError holds the cause.
//
// For a signature to be valid, it must have been signed by the leaf certificate
// in the certificate chain of the archive.
//
// If there is more than one certificate in the chain, each certificate must come
// before the one that has issued it. This is verified by checking whether the
// signature of each certificate can be verified against the public key of the
// certificate following it.
//
// The signature covers the table of contents, including the checksum of each
// file, but the contents of the files are not checked here. Use
// [File.VerifyChecksum] to check them.
//
// A valid signature does not establish trust in the signer: anyone can sign an
// archive with a certificate of their own. The Reader does not check whether the
// leaf certificate and/or any intermediate certificates are trusted. It is up to
// users of this package to determine whether they wish to trust the certificate
// chain, which is in the Certificates field of the Reader.
func (r *Reader) ValidSignature() bool {
	return r.HasSignature() && r.SignatureError == nil
}

func xmlFileToFileInfo(xmlFile *xmlFile) (fi FileInfo, err error) {
	var t time.Time
	if xmlFile.Ctime != "" {
		t, err = time.Parse(time.RFC3339, xmlFile.Ctime)
		if err != nil {
			return
		}
		fi.Ctime = t.Unix()
	}

	if xmlFile.Mtime != "" {
		t, err = time.Parse(time.RFC3339, xmlFile.Mtime)
		if err != nil {
			return
		}
		fi.Mtime = t.Unix()
	}

	if xmlFile.Atime != "" {
		t, err = time.Parse(time.RFC3339, xmlFile.Atime)
		if err != nil {
			return
		}
		fi.Atime = t.Unix()
	}

	fi.Group = xmlFile.Group
	fi.Gid = xmlFile.Gid

	fi.User = xmlFile.User
	fi.Uid = xmlFile.Uid

	fi.Mode = xmlFile.Mode

	fi.Inode = xmlFile.Inode
	fi.DeviceNo = xmlFile.DeviceNo

	return
}

// Convert a xmlFileChecksum to a FileChecksum.
func fileChecksumFromXml(f *FileChecksum, x *xmlFileChecksum) (err error) {
	f.Sum, err = hex.DecodeString(x.Digest)
	if err != nil {
		return
	}

	switch strings.ToUpper(x.Style) {
	case "MD5":
		f.Kind = FileChecksumKindMD5
	case "SHA1":
		f.Kind = FileChecksumKindSHA1
	default:
		return ErrChecksumUnsupported
	}

	return nil
}

// Create a new SectionReader that is limited to reading from the file's heap
func (r *Reader) newHeapReader() *io.SectionReader {
	return io.NewSectionReader(r.xar, r.heapOffset, r.size-r.heapOffset)
}

// Reads the file tree from a parse XAR TOC into the Reader.
func (r *Reader) readXmlFileTree(xmlFile *xmlFile, dir string) (err error) {
	xf := &File{}
	xf.heap = r.newHeapReader()

	if xmlFile.Type == "file" {
		xf.Type = FileTypeFile
	} else if xmlFile.Type == "directory" {
		xf.Type = FileTypeDirectory
	} else {
		return
	}

	xf.Id, err = strconv.ParseUint(xmlFile.Id, 10, 0)
	if err != nil {
		return
	}

	xf.Name = path.Join(dir, xmlFile.Name)

	xf.Info, err = xmlFileToFileInfo(xmlFile)
	if err != nil {
		return
	}

	if xf.Type == FileTypeFile && xmlFile.Data == nil {
		err = ErrFileNoData
		return
	}
	if xf.Type == FileTypeFile {
		xf.EncodingMimetype = xmlFile.Data.Encoding.Style
		xf.Size = xmlFile.Data.Size
		xf.length = xmlFile.Data.Length
		xf.offset = xmlFile.Data.Offset

		err = fileChecksumFromXml(&xf.CompressedChecksum, &xmlFile.Data.ArchivedChecksum)
		if err != nil {
			return
		}

		err = fileChecksumFromXml(&xf.ExtractedChecksum, &xmlFile.Data.ExtractedChecksum)
		if err != nil {
			return
		}
	}

	if xf.Type != FileTypeDirectory {
		r.Files[xf.Id] = xf
	}

	if xf.Type == FileTypeDirectory {
		for _, subXmlFile := range xmlFile.File {
			err = r.readXmlFileTree(subXmlFile, xf.Name)
			if err != nil {
				return
			}
		}
	}

	return
}

// Open returns a ReadCloser that provides access to the file's
// uncompressed content.
func (f *File) Open() (rc io.ReadCloser, err error) {
	r := io.NewSectionReader(f.heap, f.offset, f.length)
	switch f.EncodingMimetype {
	case "application/octet-stream":
		rc = io.NopCloser(r)
	case "application/x-gzip":
		rc, err = zlib.NewReader(r)
	case "application/x-bzip2":
		rc = io.NopCloser(bzip2.NewReader(r))
	default:
		err = ErrFileEncodingUnsupported
	}
	return rc, err
}

// OpenRaw returns a SectionReader that provides access to the file's
// raw content. The encoding of the raw content is specified in
// the File's EncodingMimetype field.
func (f *File) OpenRaw() *io.SectionReader {
	return io.NewSectionReader(f.heap, f.offset, f.length)
}

// Verify that the compressed content of the File in the
// archive matches the stored checksum.
func (f *File) VerifyChecksum() bool {
	// Non-files are implicitly OK, since all metadata
	// is stored in the TOC.
	if f.Type != FileTypeFile {
		return true
	}

	var hasher hash.Hash
	switch f.CompressedChecksum.Kind {
	case FileChecksumKindSHA1:
		hasher = sha1.New()
	case FileChecksumKindMD5:
		hasher = md5.New()
	default:
		return false
	}

	io.Copy(hasher, io.NewSectionReader(f.heap, f.offset, f.length))
	sum := hasher.Sum(nil)
	return bytes.Equal(sum, f.CompressedChecksum.Sum)
}
