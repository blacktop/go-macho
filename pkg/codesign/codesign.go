package codesign

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/bits"
	"strconv"
	"strings"

	"github.com/blacktop/go-macho/pkg/codesign/types"
	mtypes "github.com/blacktop/go-macho/types"
)

// CodeSignature object
type CodeSignature struct {
	CodeDirectories              []types.CodeDirectory `json:"code_directories,omitempty"`
	Requirements                 []types.Requirement   `json:"requirements,omitempty"`
	CMSSignature                 []byte                `json:"cms_signature,omitempty"`
	Entitlements                 string                `json:"entitlements,omitempty"`
	EntitlementsDER              []byte                `json:"entitlements_der,omitempty"`
	LaunchConstraintsSelf        []byte                `json:"launch_constraints_self,omitempty"`
	LaunchConstraintsParent      []byte                `json:"launch_constraints_parent,omitempty"`
	LaunchConstraintsResponsible []byte                `json:"launch_constraints_responsible,omitempty"`
	LibraryConstraints           []byte                `json:"library_constraints,omitempty"`
	Errors                       []error               `json:"errors,omitempty"`
}

// MarshalJSON custom JSON marshaller for CodeSignature
func (cs *CodeSignature) MarshalJSON() ([]byte, error) {
	var (
		err                         error
		lcself, lcpar, lcresp, libc *types.LaunchContraints
	)
	if len(cs.LaunchConstraintsSelf) > 0 {
		lcself, err = types.ParseLaunchContraints(cs.LaunchConstraintsSelf)
		if err != nil {
			return nil, fmt.Errorf("failed to parse launch constraints (self): %w", err)
		}
	}
	if len(cs.LaunchConstraintsParent) > 0 {
		lcpar, err = types.ParseLaunchContraints(cs.LaunchConstraintsParent)
		if err != nil {
			return nil, fmt.Errorf("failed to parse launch constraints (parent): %w", err)
		}
	}
	if len(cs.LaunchConstraintsResponsible) > 0 {
		lcresp, err = types.ParseLaunchContraints(cs.LaunchConstraintsResponsible)
		if err != nil {
			return nil, fmt.Errorf("failed to parse launch constraints (responsible): %w", err)
		}
	}
	if len(cs.LibraryConstraints) > 0 {
		libc, err = types.ParseLaunchContraints(cs.LibraryConstraints)
		if err != nil {
			return nil, fmt.Errorf("failed to parse library constraints: %w", err)
		}
	}
	return json.Marshal(&struct {
		CodeDirectories              []types.CodeDirectory   `json:"code_directories,omitempty"`
		Requirements                 []types.Requirement     `json:"requirements,omitempty"`
		CMSSignature                 []byte                  `json:"cms_signature,omitempty"`
		Entitlements                 string                  `json:"entitlements,omitempty"`
		EntitlementsDER              []byte                  `json:"entitlements_der,omitempty"`
		LaunchConstraintsSelf        *types.LaunchContraints `json:"launch_constraints_self,omitempty"`
		LaunchConstraintsParent      *types.LaunchContraints `json:"launch_constraints_parent,omitempty"`
		LaunchConstraintsResponsible *types.LaunchContraints `json:"launch_constraints_responsible,omitempty"`
		LibraryConstraints           *types.LaunchContraints `json:"library_constraints,omitempty"`
		Errors                       []string                `json:"errors,omitempty"`
	}{
		CodeDirectories:              cs.CodeDirectories,
		Requirements:                 cs.Requirements,
		CMSSignature:                 cs.CMSSignature,
		Entitlements:                 cs.Entitlements,
		EntitlementsDER:              cs.EntitlementsDER,
		LaunchConstraintsSelf:        lcself,
		LaunchConstraintsParent:      lcpar,
		LaunchConstraintsResponsible: lcresp,
		LibraryConstraints:           libc,
		Errors: func() []string {
			var errs []string
			for _, e := range cs.Errors {
				errs = append(errs, e.Error())
			}
			return errs
		}(),
	})
}

// blobReader reads the blobs of a code signature.
type blobReader struct {
	*bytes.Reader
	data []byte // what Reader reads
	used uint64 // total length of the blobs read so far
}

// use counts a blob of length bytes. Each slot has a blob of its own, so
// together they fit in the signature. Otherwise a small signature could list
// one large blob thousands of times.
func (r *blobReader) use(length uint32) error {
	r.used += uint64(length)
	if r.used > uint64(r.Size()) {
		return fmt.Errorf("blobs overlap: the first ones take %d bytes "+
			"of the %d-byte code signature", r.used, r.Size())
	}
	return nil
}

// ParseCodeSignature parses the LC_CODE_SIGNATURE data
func ParseCodeSignature(cmddat []byte) (*CodeSignature, error) {
	r := &blobReader{Reader: bytes.NewReader(cmddat), data: cmddat}
	cs := &CodeSignature{}

	csBlob := types.SuperBlob{}
	if err := binary.Read(r, binary.BigEndian, &csBlob.SbHeader); err != nil {
		return nil, err
	}

	size := uint64(csBlob.Count) * uint64(binary.Size(types.BlobIndex{}))
	if size > uint64(r.Len()) {
		return nil, fmt.Errorf(
			"index of %d blobs takes %d bytes but the code signature has %d left",
			csBlob.Count, size, r.Len())
	}
	csIndex := make([]types.BlobIndex, csBlob.Count)
	if err := binary.Read(r, binary.BigEndian, &csIndex); err != nil {
		return nil, err
	}

	for _, index := range csIndex {
		if err := cs.parseSlot(r, index); err != nil {
			return nil, err
		}
	}
	return cs, nil
}

func (cs *CodeSignature) parseSlot(r *blobReader, index types.BlobIndex) error {
	r.Seek(int64(index.Offset), io.SeekStart)

	if slot, ok := dataSlots[index.Type]; ok {
		data, err := readSlotData(r, index, slot.magic)
		if err != nil {
			return err
		}
		slot.store(cs, data)
		return nil
	}

	switch index.Type {
	case types.CSSLOT_CODEDIRECTORY, types.CSSLOT_ALTERNATE_CODEDIRECTORIES:
		cd, err := parseCodeDirectory(r, index.Offset)
		if err != nil {
			return err
		}
		cs.CodeDirectories = append(cs.CodeDirectories, *cd)
	case types.CSSLOT_REQUIREMENTS:
		return cs.parseRequirements(r, index.Offset)
	case types.CSSLOT_INFOSLOT, types.CSSLOT_RESOURCEDIR, types.CSSLOT_APPLICATION,
		types.CSSLOT_REP_SPECIFIC, types.CSSLOT_IDENTIFICATIONSLOT, types.CSSLOT_TICKETSLOT:
		// Valid slots whose contents CodeSignature does not represent.
	default:
		cs.Errors = append(cs.Errors,
			fmt.Errorf("unknown slot type: %s, please notify author", index.Type))
	}
	return nil
}

// dataSlots are the slots whose blob payload is stored as is.
var dataSlots = map[types.SlotType]struct {
	magic types.Magic
	store func(cs *CodeSignature, data []byte)
}{
	types.CSSLOT_ENTITLEMENTS: {types.MAGIC_EMBEDDED_ENTITLEMENTS,
		func(cs *CodeSignature, data []byte) { cs.Entitlements = string(data) }},
	// NOTE: openssl pkcs7 -inform DER -in <data> -print_certs -text -noout
	types.CSSLOT_CMS_SIGNATURE: {types.MAGIC_BLOBWRAPPER,
		func(cs *CodeSignature, data []byte) { cs.CMSSignature = data }},
	types.CSSLOT_ENTITLEMENTS_DER: {types.MAGIC_EMBEDDED_ENTITLEMENTS_DER,
		func(cs *CodeSignature, data []byte) { cs.EntitlementsDER = data }},
	types.CSSLOT_LAUNCH_CONSTRAINT_SELF: {types.MAGIC_EMBEDDED_LAUNCH_CONSTRAINT,
		func(cs *CodeSignature, data []byte) { cs.LaunchConstraintsSelf = data }},
	types.CSSLOT_LAUNCH_CONSTRAINT_PARENT: {types.MAGIC_EMBEDDED_LAUNCH_CONSTRAINT,
		func(cs *CodeSignature, data []byte) { cs.LaunchConstraintsParent = data }},
	types.CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE: {types.MAGIC_EMBEDDED_LAUNCH_CONSTRAINT,
		func(cs *CodeSignature, data []byte) { cs.LaunchConstraintsResponsible = data }},
	types.CSSLOT_LIBRARY_CONSTRAINT: {types.MAGIC_EMBEDDED_LAUNCH_CONSTRAINT,
		func(cs *CodeSignature, data []byte) { cs.LibraryConstraints = data }},
}

func readSlotData(r *blobReader, index types.BlobIndex, magic types.Magic) ([]byte, error) {
	hdr := types.BlobHeader{}
	if err := binary.Read(r, binary.BigEndian, &hdr); err != nil {
		return nil, err
	}
	if hdr.Magic != magic {
		return nil, fmt.Errorf("invalid blob magic in slot %s: %s", index.Type, hdr.Magic)
	}
	return readPayload(r, hdr.Length, binary.Size(hdr), index.Offset)
}

// readPayload reads the rest of the total-byte blob at offset, whose header
// has just been read from r.
func readPayload(r *blobReader, total uint32, headerSize int, offset uint32) ([]byte, error) {
	if total < uint32(headerSize) {
		return nil, fmt.Errorf("invalid blob length %d (header %d)", total, headerSize)
	}
	if uint64(offset)+uint64(total) > uint64(r.Size()) {
		return nil, fmt.Errorf("blob length %d exceeds code signature data", total)
	}
	if err := r.use(total); err != nil {
		return nil, err
	}
	data := make([]byte, int(total)-headerSize)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	return data, nil
}

func (cs *CodeSignature) parseRequirements(r *blobReader, offset uint32) error {
	var hdr types.RequirementsBlob
	if err := binary.Read(r, binary.BigEndian, &hdr); err != nil {
		return err
	}
	reqData, err := readPayload(r, hdr.Length, binary.Size(hdr), offset)
	if err != nil {
		return err
	}
	reqs, err := types.ParseRequirementSet(hdr, reqData)
	if err != nil {
		return fmt.Errorf("failed to parse CSSLOT_REQUIREMENTS: %w", err)
	}
	cs.Requirements = append(cs.Requirements, reqs...)
	return nil
}

func parseCodeDirectory(blobs *blobReader, offset uint32) (*types.CodeDirectory, error) {
	var cd types.CodeDirectory
	if err := readCodeDirectoryBlobHeader(blobs.Reader, &cd, offset); err != nil {
		return nil, err
	}
	if err := blobs.use(cd.BlobHeader.Length); err != nil {
		return nil, err
	}
	// All that the header locates is in the directory, so r ends where that does.
	end := uint64(offset) + uint64(cd.BlobHeader.Length)
	r := bytes.NewReader(blobs.data[:end])
	r.Seek(int64(offset)+int64(binary.Size(cd.BlobHeader)), io.SeekStart)
	if err := binary.Read(r, binary.BigEndian, &cd.Header.CdEarliest); err != nil {
		return nil, err
	}
	warnUnsupportedVersion(&cd)
	if err := readVersionedHeader(r, &cd); err != nil {
		return nil, err
	}
	if err := checkHashSlots(&cd); err != nil {
		return nil, err
	}

	cd.CDHash = cdHash(&cd, blobs.data[offset:end])

	if err := readCodeDirectoryData(r, &cd, offset); err != nil {
		return nil, err
	}
	if err := readHashSlots(r, &cd, offset); err != nil {
		return nil, err
	}
	return &cd, nil
}

func cdHash(cd *types.CodeDirectory, cdData []byte) string {
	switch cd.Header.HashType {
	case types.HASHTYPE_SHA1:
		return fmt.Sprintf("%x", sha1.Sum(cdData))
	case types.HASHTYPE_SHA256:
		return fmt.Sprintf("%x", sha256.Sum256(cdData))
	default:
		return fmt.Sprintf("unsupported code directory hash type %s, please notify author",
			cd.Header.HashType)
	}
}

func readCodeDirectoryBlobHeader(r *bytes.Reader, cd *types.CodeDirectory, offset uint32) error {
	if err := binary.Read(r, binary.BigEndian, &cd.BlobHeader); err != nil {
		return err
	}
	if cd.BlobHeader.Magic != types.MAGIC_CODEDIRECTORY {
		return fmt.Errorf("invalid CSSLOT_(ALTERNATE_)CODEDIRECTORY blob magic: %#x",
			cd.BlobHeader.Magic)
	}
	if cd.BlobHeader.Length < uint32(binary.Size(cd.BlobHeader)) {
		return fmt.Errorf("invalid CodeDirectory length %d", cd.BlobHeader.Length)
	}
	if uint64(offset)+uint64(cd.BlobHeader.Length) > uint64(r.Size()) {
		return fmt.Errorf("CodeDirectory length %d exceeds code signature data",
			cd.BlobHeader.Length)
	}
	return nil
}

func warnUnsupportedVersion(cd *types.CodeDirectory) {
	if cd.Header.Version < types.EARLIEST_VERSION {
		fmt.Printf("unsupported type or version of signature: %#x (too old)\n", cd.Header.Version)
	} else if cd.Header.Version > types.COMPATIBILITY_LIMIT {
		fmt.Printf("unsupported type or version of signature: %#x (too new)\n", cd.Header.Version)
	}
}

// readVersionedHeader reads the header fields that follow CdEarliest in cd's
// version. Each version appends its fields to those of the version before it.
func readVersionedHeader(r *bytes.Reader, cd *types.CodeDirectory) error {
	hdr := &cd.Header
	for _, part := range []struct {
		supported bool
		fields    any
	}{
		{hdr.Version >= types.SUPPORTS_SCATTER, &hdr.CdScatter},
		{hdr.Version >= types.SUPPORTS_TEAMID, &hdr.CdTeamID},
		{hdr.Version >= types.SUPPORTS_CODELIMIT64, &hdr.CdCodeLimit64},
		{hdr.Version >= types.SUPPORTS_EXECSEG, &hdr.CdExecSeg},
		{hdr.Version >= types.SUPPORTS_RUNTIME, &hdr.CdRuntime},
		{hdr.Version >= types.SUPPORTS_LINKAGE, &hdr.CdLinkage},
	} {
		if !part.supported {
			break
		}
		if err := binary.Read(r, binary.BigEndian, part.fields); err != nil {
			return err
		}
	}
	if hdr.CodeLimit64 > 0 {
		cd.CodeLimit = hdr.CodeLimit64
	} else if hdr.Version >= types.SUPPORTS_CODELIMIT64 {
		cd.CodeLimit = uint64(hdr.CodeLimit)
	}
	return nil
}

// checkHashSlots checks that cd's hash size matches its hash type, that its
// special and code slots lie inside the directory and that the file offsets of
// the code slots' pages fit in 64 bits.
func checkHashSlots(cd *types.CodeDirectory) error {
	if want := hashSize(cd); cd.Header.HashSize == 0 || cd.Header.HashSize != want {
		return fmt.Errorf("invalid CodeDirectory hash size %d for hash type %s",
			cd.Header.HashSize, cd.Header.HashType)
	}

	size, start := uint64(cd.Header.HashSize), uint64(cd.Header.HashOffset)
	if special := uint64(cd.Header.NSpecialSlots) * size; special > start {
		return fmt.Errorf("CodeDirectory has %d special slots (%d bytes) but hash offset %d",
			cd.Header.NSpecialSlots, special, start)
	}
	if end := start + uint64(cd.Header.NCodeSlots)*size; end > uint64(cd.BlobHeader.Length) {
		return fmt.Errorf("CodeDirectory has %d code slots ending at %d but length %d",
			cd.Header.NCodeSlots, end, cd.BlobHeader.Length)
	}
	// Slot 0 is at offset 0 whatever the page size.
	last := uint64(max(cd.Header.NCodeSlots, 1)) - 1
	if last > math.MaxUint64>>cd.Header.PageSize {
		return fmt.Errorf("file offset of CodeDirectory code slot %d with page size 2^%d "+
			"does not fit in 64 bits", last, cd.Header.PageSize)
	}
	return nil
}

// hashSize returns the size that cd's hash type requires. An unknown type
// requires no particular size.
func hashSize(cd *types.CodeDirectory) uint8 {
	switch cd.Header.HashType {
	case types.HASHTYPE_SHA1:
		return types.HASH_SIZE_SHA1
	case types.HASHTYPE_SHA256:
		return types.HASH_SIZE_SHA256
	case types.HASHTYPE_SHA256_TRUNCATED:
		return types.HASH_SIZE_SHA256_TRUNCATED
	case types.HASHTYPE_SHA384:
		return sha512.Size384
	case types.HASHTYPE_SHA512:
		return sha512.Size
	default:
		return cd.Header.HashSize
	}
}

// readCodeDirectoryData reads the data that cd's header fields locate, other
// than the hash slots. Fields that cd's version lacks are zero.
func readCodeDirectoryData(r *bytes.Reader, cd *types.CodeDirectory, offset uint32) error {
	// The sum of two 32-bit offsets can take 33 bits.
	base := int64(offset)
	if cd.Header.ScatterOffset > 0 {
		start := base + int64(cd.Header.ScatterOffset)
		r.Seek(start, io.SeekStart)
		if err := binary.Read(r, binary.BigEndian, &cd.Scatter); err != nil {
			return fmt.Errorf("failed to read SUPPORTS_SCATTER @ %#x: %v", start, err)
		}
	}
	var err error
	if cd.Header.TeamOffset > 0 {
		start := base + int64(cd.Header.TeamOffset)
		cd.TeamID, err = readCString(r, start)
		if err != nil {
			return fmt.Errorf("failed to read SUPPORTS_TEAMID @ %#x: %v", start, err)
		}
	}
	if err := readPreEncryptSlots(r, cd, base); err != nil {
		return err
	}
	if err := readLinkageData(r, cd, base); err != nil {
		return err
	}
	start := base + int64(cd.Header.IdentOffset)
	cd.ID, err = readCString(r, start)
	if err != nil {
		return fmt.Errorf("failed to read CodeDirectory ID at: %d: %v", start, err)
	}
	return nil
}

func readCString(r *bytes.Reader, offset int64) (string, error) {
	r.Seek(offset, io.SeekStart)
	s, err := bufio.NewReader(r).ReadString('\x00')
	if err != nil {
		return "", err
	}
	return strings.Trim(s, "\x00"), nil
}

// readPreEncryptSlots reads the pre-encryption hashes of the CodeDirectory at
// base, one for each code slot. checkHashSlots must have accepted cd.
func readPreEncryptSlots(r *bytes.Reader, cd *types.CodeDirectory, base int64) error {
	if cd.Header.Version >= types.SUPPORTS_RUNTIME {
		cd.RuntimeVersion = cd.Header.Runtime.String()
	}
	if cd.Header.PreEncryptOffset == 0 {
		return nil
	}
	start := base + int64(cd.Header.PreEncryptOffset)
	r.Seek(start, io.SeekStart)
	count, size := cd.Header.NCodeSlots, uint32(cd.Header.HashSize)
	hashes, err := readHashes(r, count, size)
	if err != nil {
		return fmt.Errorf("failed to read the %d SUPPORTS_RUNTIME PreEncrypt hash slots @ %#x: %v",
			count, start, err)
	}
	for i := uint32(0); i < count; i++ {
		cd.PreEncryptSlots = append(cd.PreEncryptSlots, hashAt(hashes, i, size))
	}
	return nil
}

// readLinkageData reads the linkage data of the CodeDirectory at base.
// TODO: what IS linkage
func readLinkageData(r *bytes.Reader, cd *types.CodeDirectory, base int64) error {
	if cd.Header.LinkageOffset == 0 {
		return nil
	}
	start := base + int64(cd.Header.LinkageOffset)
	r.Seek(start, io.SeekStart)
	if uint64(cd.Header.LinkageSize) > uint64(r.Len()) {
		return fmt.Errorf(
			"failed to read SUPPORTS_LINKAGE @ %#x: size %d exceeds the %d bytes left",
			start, cd.Header.LinkageSize, r.Len())
	}
	cd.LinkageData = make([]byte, cd.Header.LinkageSize)
	_, err := io.ReadFull(r, cd.LinkageData)
	return err
}

// readHashSlots reads the special slots and the code slots that follow them.
// checkHashSlots must have accepted cd.
func readHashSlots(r *bytes.Reader, cd *types.CodeDirectory, offset uint32) error {
	hashSize := uint32(cd.Header.HashSize)
	start := int64(offset) + int64(cd.Header.HashOffset) -
		int64(cd.Header.NSpecialSlots)*int64(hashSize)
	r.Seek(start, io.SeekStart)
	special, err := readHashes(r, cd.Header.NSpecialSlots, hashSize)
	if err != nil {
		return err
	}
	code, err := readHashes(r, cd.Header.NCodeSlots, hashSize)
	if err != nil {
		return err
	}

	if count := cd.Header.NSpecialSlots; count > 0 {
		cd.SpecialSlots = make([]types.SpecialSlot, 0, count)
	}
	for slot := cd.Header.NSpecialSlots; slot > 0; slot-- {
		hash := hashAt(special, cd.Header.NSpecialSlots-slot, hashSize)
		cd.SpecialSlots = append(cd.SpecialSlots, types.SpecialSlot{
			Index: slot,
			Hash:  hash,
			Desc:  specialSlotDesc(cd, slot, hash),
		})
	}

	pageSize := uint64(1) << cd.Header.PageSize
	if count := cd.Header.NCodeSlots; count > 0 {
		cd.CodeSlots = make([]types.CodeSlot, 0, count)
	}
	var desc []byte
	for i := uint32(0); i < cd.Header.NCodeSlots; i++ {
		page := uint64(i) * pageSize
		slot := types.CodeSlot{
			Index: i,
			// Page has 32 bits, so the pages past 4 GiB have its largest value. Desc
			// has the offset of those too.
			Page: uint32(min(page, math.MaxUint32)),
			Hash: hashAt(code, i, hashSize),
		}
		desc = appendCodeSlotDesc(desc[:0], cd, &slot, page)
		slot.Desc = string(desc)
		cd.CodeSlots = append(cd.CodeSlots, slot)
	}
	return nil
}

// readHashes reads count hashes into one buffer.
func readHashes(r *bytes.Reader, count, size uint32) ([]byte, error) {
	hashes := make([]byte, uint64(count)*uint64(size))
	_, err := io.ReadFull(r, hashes)
	return hashes, err
}

// hashAt returns the hash at index in hashes. It has only its own capacity, so
// appending to it does not overwrite the next one.
func hashAt(hashes []byte, index, size uint32) []byte {
	start := uint64(index) * uint64(size)
	end := start + uint64(size)
	return hashes[start:end:end]
}

// appendCodeSlotDesc appends "Slot   %d (File page @0x%04X):\t%x" for the slot
// of the page at the file offset page. It does not use fmt because a large
// binary has tens of thousands of code slots.
func appendCodeSlotDesc(
	buf []byte, cd *types.CodeDirectory, slot *types.CodeSlot, page uint64,
) []byte {
	buf = append(buf, "Slot   "...)
	buf = strconv.AppendUint(buf, uint64(slot.Index), 10)
	buf = append(buf, " (File page @0x"...)
	const minPageDigits = 4
	for digits := max((bits.Len64(page)+3)/4, minPageDigits); digits > 0; digits-- {
		buf = append(buf, "0123456789ABCDEF"[page>>(4*(digits-1))&0xf])
	}
	buf = append(buf, "):\t"...)
	if cd.Header.HashType == types.HASHTYPE_SHA256 &&
		bytes.Equal(slot.Hash, types.NULL_PAGE_SHA256_HASH) {
		return append(buf, "NULL PAGE HASH"...)
	}
	start := len(buf)
	buf = append(buf, make([]byte, hex.EncodedLen(len(slot.Hash)))...)
	hex.Encode(buf[start:], slot.Hash)
	return buf
}

func specialSlotDesc(cd *types.CodeDirectory, slot uint32, hash []byte) string {
	name := types.SlotType(slot).String() + ":"
	switch {
	case bytes.Equal(hash, make([]byte, len(hash))): // empty hash
		return fmt.Sprintf("Special Slot   %d %-22v Not Bound", slot, name)
	case bytes.Equal(hash, types.EmptySha256ReqSlot) && slot == uint32(types.CSSLOT_REQUIREMENTS) &&
		cd.Header.HashType == types.HASHTYPE_SHA256:
		return fmt.Sprintf("Special Slot   %d %-22v Empty Requirement Set", slot, name)
	default:
		return fmt.Sprintf("Special Slot   %d %-22v %x", slot, name, hash)
	}
}

type slotHashes struct {
	InfoPlist       []byte
	Requirements    []byte
	ResourceDir     []byte
	Entitlements    []byte
	AppSpecific     []byte
	DmgSpecific     []byte
	EntitlementsDER []byte
}

type Config struct {
	ID                  string
	TeamID              string
	IsMain              bool
	Flags               types.CDFlag
	CodeSize            uint64
	TextOffset          uint64
	TextSize            uint64
	NSpecialSlots       uint32
	SpecialSlots        []types.SpecialSlot
	InfoPlist           []byte
	Entitlements        []byte
	EntitlementsDER     []byte
	ResourceDirSlotHash []byte
	SlotHashes          slotHashes
	RuntimeVersion      mtypes.Version
	CertChain           []*x509.Certificate
	SignerFunction      func([]byte) ([]byte, error)
}

func (c *Config) InitSlotHashes() {
	c.SlotHashes = slotHashes{
		InfoPlist:       types.EmptySha256Slot,
		Requirements:    types.EmptySha256ReqSlot,
		ResourceDir:     types.EmptySha256Slot,
		Entitlements:    types.EmptySha256Slot,
		AppSpecific:     types.EmptySha256Slot,
		DmgSpecific:     types.EmptySha256Slot,
		EntitlementsDER: types.EmptySha256Slot,
	}
}

func Sign(r io.Reader, config *Config) ([]byte, error) {
	var err error
	var buf bytes.Buffer
	var reqBlob types.Blob
	var entBlob types.Blob
	var entDerBlob types.Blob

	sb := types.NewSuperBlob(types.MAGIC_EMBEDDED_SIGNATURE)

	// Requirements /////////////////////////////////////////////
	reqBlob, err = types.CreateRequirements(config.ID, config.CertChain, config.Flags == types.ADHOC)
	if err != nil {
		return nil, fmt.Errorf("failed to create Requirements: %v", err)
	}
	if config.Flags != types.ADHOC {
		config.SlotHashes.Requirements, err = reqBlob.Sha256Hash()
		if err != nil {
			return nil, fmt.Errorf("failed to hash Requirements: %v", err)
		}
	}

	config.NSpecialSlots = uint32(2)
	if len(config.SpecialSlots) > 0 {
		config.NSpecialSlots = uint32(len(config.SpecialSlots))
	}
	if config.NSpecialSlots < uint32(types.CSSLOT_RESOURCEDIR) &&
		len(config.SlotHashes.ResourceDir) > 0 && !bytes.Equal(config.SlotHashes.ResourceDir, types.EmptySha256Slot) {
		config.NSpecialSlots = uint32(types.CSSLOT_RESOURCEDIR)
	}
	if config.NSpecialSlots > uint32(types.CSSLOT_ENTITLEMENTS_DER) {
		return nil, fmt.Errorf("cannot re-sign a code directory with %d special slots: "+
			"launch/library constraint slots (8-11) are not supported", config.NSpecialSlots)
	}

	// Entitlements /////////////////////////////////////////////
	if len(config.Entitlements) > 0 {
		config.NSpecialSlots = 7
		entBlob = types.NewBlob(types.MAGIC_EMBEDDED_ENTITLEMENTS, config.Entitlements)
		config.SlotHashes.Entitlements, err = entBlob.Sha256Hash()
		if err != nil {
			return nil, fmt.Errorf("failed to hash entitlements plist blob: %v", err)
		}
		if prev := previousSlotHash(config.SpecialSlots, types.CSSLOT_ENTITLEMENTS); prev != nil && !bytes.Equal(prev, config.SlotHashes.Entitlements) {
			return nil, fmt.Errorf("previous and calculated entitlements plist hashes do not match")
		}
		if len(config.EntitlementsDER) == 0 && previousSlotHash(config.SpecialSlots, types.CSSLOT_ENTITLEMENTS_DER) == nil {
			config.NSpecialSlots = 5
		} else {
			entDerBlob = types.NewBlob(types.MAGIC_EMBEDDED_ENTITLEMENTS_DER, config.EntitlementsDER)
			config.SlotHashes.EntitlementsDER, err = entDerBlob.Sha256Hash()
			if err != nil {
				return nil, fmt.Errorf("failed to hash entitlements asn1/der blob: %v", err)
			}
			if prev := previousSlotHash(config.SpecialSlots, types.CSSLOT_ENTITLEMENTS_DER); prev != nil && !bytes.Equal(prev, config.SlotHashes.EntitlementsDER) {
				return nil, fmt.Errorf("previous and calculated entitlements asn1/der hashes do not match")
			}
		}
	}

	// CodeDirectory ////////////////////////////////////////////
	cdbuf, err := createCodeDirectory(r, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create CodeDirectory: %v", err)
	}
	// Blobs ////////////////////////////////////////////////////
	sb.AddBlob(types.CSSLOT_CODEDIRECTORY, types.NewBlob(types.MAGIC_CODEDIRECTORY, cdbuf.Bytes()))
	sb.AddBlob(types.CSSLOT_REQUIREMENTS, reqBlob)
	if len(config.Entitlements) > 0 {
		sb.AddBlob(types.CSSLOT_ENTITLEMENTS, entBlob)
	}
	if len(config.EntitlementsDER) > 0 {
		sb.AddBlob(types.CSSLOT_ENTITLEMENTS_DER, entDerBlob)
	}
	if config.SignerFunction != nil {
		cdblob, err := sb.GetBlob(types.CSSLOT_CODEDIRECTORY)
		if err != nil {
			return nil, fmt.Errorf("failed to get CodeDirectory blob: %v", err)
		}
		cddata, err := cdblob.Bytes()
		if err != nil {
			return nil, fmt.Errorf("failed to get CodeDirectory blob data: %v", err)
		}
		cert, err := config.SignerFunction(cddata)
		if err != nil {
			return nil, fmt.Errorf("failed to sign CodeDirectory blob: %v", err)
		}
		sb.AddBlob(types.CSSLOT_CMS_SIGNATURE, types.NewBlob(types.MAGIC_BLOBWRAPPER, cert))
	} else {
		sb.AddBlob(types.CSSLOT_CMS_SIGNATURE, types.NewBlob(types.MAGIC_BLOBWRAPPER, []byte{}))
	}

	if uint32(sb.Size()) < sb.Length { // TODO: should I remove this check?
		return nil, fmt.Errorf("SuperBlob size mismatch: calculated Size %d != Length %d", sb.Size(), sb.Length)
	}

	// write SuperBlob
	if err := sb.Write(&buf, binary.BigEndian); err != nil {
		return nil, fmt.Errorf("failed to write SuperBlob: %v", err)
	}

	return buf.Bytes(), nil
}

func nCodeSlots(config *Config) uint32 {
	return uint32((int(config.CodeSize) + types.PAGE_SIZE - 1) / types.PAGE_SIZE)
}

func EstimateCodeSignatureSize(config *Config) uint64 {
	cdHeaderSize := binary.Size(types.BlobHeader{}) + binary.Size(types.CodeDirectoryType{})
	cdVariableSize := len(config.ID) + 1 + len(types.EmptySha256Slot)*int(config.NSpecialSlots+nCodeSlots(config))
	extraSlotsSize := 0
	if len(config.Entitlements) > 0 {
		extraSlotsSize += binary.Size(types.BlobHeader{}) + len(config.Entitlements)
	}
	if len(config.EntitlementsDER) > 0 {
		extraSlotsSize += binary.Size(types.BlobHeader{}) + len(config.EntitlementsDER)
	}
	extraSlotsSize += 1024 // guess at maximum size of requirements
	sigSize := 1 << 14     // guess at size of CMS blob, including timestamp
	for _, cert := range config.CertChain {
		sigSize += len(cert.Raw)
	}
	return uint64(cdHeaderSize + cdVariableSize + extraSlotsSize + sigSize)
}

// previousSlotHash returns the hash the previous signature bound to slot, or
// nil if that signature had no such slot or left it unbound (all zeros).
func previousSlotHash(slots []types.SpecialSlot, slot types.SlotType) []byte {
	for _, s := range slots {
		if s.Index != uint32(slot) {
			continue
		}
		if bytes.Equal(s.Hash, make([]byte, len(s.Hash))) {
			return nil
		}
		return s.Hash
	}
	return nil
}

func createCodeDirectory(r io.Reader, config *Config) (*bytes.Buffer, error) {
	var cddelta int
	var cdbuf bytes.Buffer

	// Info.plist ///////////////////////////////////////////////
	if config.InfoPlist != nil {
		h := sha256.New()
		if _, err := h.Write(config.InfoPlist); err != nil {
			return nil, fmt.Errorf("failed to hash Info.plist: %v", err)
		}
		config.SlotHashes.InfoPlist = h.Sum(nil)
		if prev := previousSlotHash(config.SpecialSlots, types.CSSLOT_INFOSLOT); prev != nil && !bytes.Equal(prev, config.SlotHashes.InfoPlist) {
			return nil, fmt.Errorf("previous and calculated Info.plist hashes do not match")
		}
	}

	// Resource Directory ///////////////////////////////////////
	if len(config.SpecialSlots) >= 3 {
		// NOTE: this is sha256sum Some.app/Contents/_CodeSignature/CodeResources (which is a XML representation of the Resources directory)
		if bytes.Equal(config.SlotHashes.ResourceDir, types.EmptySha256Slot) {
			// if the slot is empty it was NOT set by the caller (try and reuse previous value)
			config.SlotHashes.ResourceDir = config.SpecialSlots[len(config.SpecialSlots)-3].Hash
		}
		// if the slot is NOT empty it was set by the caller (and was calculated from the created CodeResources file)
	}

	// Application Specific /////////////////////////////////////
	if len(config.SpecialSlots) >= 4 {
		if bytes.Equal(config.SlotHashes.AppSpecific, types.EmptySha256Slot) {
			// if the slot is empty it was NOT set by the caller (try and reuse previous value)
			config.SlotHashes.AppSpecific = config.SpecialSlots[len(config.SpecialSlots)-4].Hash
		}
	}

	// DMG Specific /////////////////////////////////////////////
	if len(config.SpecialSlots) >= 6 {
		if bytes.Equal(config.SlotHashes.DmgSpecific, types.EmptySha256Slot) {
			// if the slot is empty it was NOT set by the caller (try and reuse previous value)
			config.SlotHashes.DmgSpecific = config.SpecialSlots[len(config.SpecialSlots)-6].Hash
		}
	}

	// calculate the CodeDirectory offsets
	identOffset := uint32(binary.Size(types.BlobHeader{}) + binary.Size(types.CodeDirectoryType{}))
	teamOffset := uint32(binary.Size(types.BlobHeader{}) + binary.Size(types.CodeDirectoryType{}) + len(config.ID) + 1)
	teamLen := len(config.TeamID)
	if teamLen > 0 {
		teamLen++
	} else {
		teamOffset = 0
	}
	hashOffset := identOffset + uint32(len(config.ID)+1+teamLen+len(types.EmptySha256Slot)*int(config.NSpecialSlots))

	cdHeader := types.CodeDirectoryType{
		CdEarliest: types.CdEarliest{
			Version:       types.SUPPORTS_RUNTIME, // TODO: support other versions (e.g.SUPPORTS_LINKAGE)
			Flags:         config.Flags,
			HashOffset:    hashOffset,
			IdentOffset:   identOffset,
			NSpecialSlots: config.NSpecialSlots,
			NCodeSlots:    nCodeSlots(config),
			CodeLimit:     uint32(config.CodeSize),
			HashSize:      sha256.Size,
			HashType:      types.HASHTYPE_SHA256,
			PageSize:      uint8(types.PAGE_SIZE_BITS),
		},
		CdTeamID: types.CdTeamID{
			TeamOffset: teamOffset,
		},
		CdExecSeg: types.CdExecSeg{
			ExecSegBase:  uint64(config.TextOffset),
			ExecSegLimit: uint64(config.TextSize),
		},
		CdRuntime: types.CdRuntime{
			Runtime: config.RuntimeVersion,
		},
	}

	// CodeDirectoryType is a variable length struct based on the Version field
	if cdHeader.Version >= types.EARLIEST_VERSION {
		cddelta = binary.Size(types.CodeDirectoryType{}) - binary.Size(types.CdEarliest{})
	}
	if cdHeader.Version >= types.SUPPORTS_SCATTER {
		cddelta -= binary.Size(types.CdScatter{})
	}
	if cdHeader.Version >= types.SUPPORTS_TEAMID {
		cddelta -= binary.Size(types.CdTeamID{})
	}
	if cdHeader.Version >= types.SUPPORTS_CODELIMIT64 {
		cddelta -= binary.Size(types.CdCodeLimit64{})
	}
	if cdHeader.Version >= types.SUPPORTS_EXECSEG {
		cddelta -= binary.Size(types.CdExecSeg{})
	}
	if cdHeader.Version >= types.SUPPORTS_RUNTIME {
		cddelta -= binary.Size(types.CdRuntime{})
	}
	if cdHeader.Version >= types.SUPPORTS_LINKAGE {
		cddelta -= binary.Size(types.CdLinkage{})
	}
	// adjust CodeDirectory header offsets
	cdHeader.IdentOffset -= uint32(cddelta)
	cdHeader.HashOffset -= uint32(cddelta)
	if cdHeader.TeamOffset != 0 {
		cdHeader.TeamOffset -= uint32(cddelta)
	}

	if config.IsMain {
		cdHeader.ExecSegFlags = types.EXECSEG_MAIN_BINARY
	}

	// write CodeDirectory header
	if err := binary.Write(&cdbuf, binary.BigEndian, &cdHeader); err != nil {
		return nil, fmt.Errorf("failed to write CodeDirectory: %v", err)
	}
	// truncate CodeDirectory header to match Version length
	cdbuf.Truncate(cdbuf.Len() - cddelta)
	// write CodeDirectory identifier
	if _, err := cdbuf.WriteString(config.ID + "\x00"); err != nil {
		return nil, fmt.Errorf("failed to write identifier %s: %v", config.ID, err)
	}
	// write team identifier
	if len(config.TeamID) > 0 {
		if _, err := cdbuf.WriteString(config.TeamID + "\x00"); err != nil {
			return nil, fmt.Errorf("failed to write team identifier %s: %v", config.TeamID, err)
		}
	}
	// write special slot hashes
	specialSlots := [][]byte{
		config.SlotHashes.EntitlementsDER,
		config.SlotHashes.DmgSpecific,
		config.SlotHashes.Entitlements,
		config.SlotHashes.AppSpecific,
		config.SlotHashes.ResourceDir,
		config.SlotHashes.Requirements,
		config.SlotHashes.InfoPlist,
	}
	slots := specialSlots[len(specialSlots)-int(config.NSpecialSlots):]
	for i, h := range slots {
		if len(h) != len(types.EmptySha256Slot) {
			slot := types.SlotType(len(slots) - i)
			return nil, fmt.Errorf("special slot %d (%s) hash is %d bytes, want %d",
				slot, slot, len(h), len(types.EmptySha256Slot))
		}
		if _, err := cdbuf.Write(h); err != nil {
			return nil, fmt.Errorf("failed to write special slot hashes: %v", err)
		}
	}
	// write page hashes
	var hashCount int
	var hashes [types.PAGE_SIZE]byte
	h := sha256.New()
	p := 0
	for p < int(config.CodeSize) {
		n, err := io.ReadFull(r, hashes[:])
		if err == io.EOF {
			break
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return nil, fmt.Errorf("failed to read file content without the signature: %v", err)
		}
		if p+n > int(config.CodeSize) {
			n = int(config.CodeSize) - p
		}
		p += n
		h.Reset()
		h.Write(hashes[:n])
		b := h.Sum(nil)
		if _, err := cdbuf.Write(b[:]); err != nil {
			return nil, fmt.Errorf("failed to write page %d hash: %v", hashCount, err)
		}
		hashCount++
	}

	return &cdbuf, nil
}
