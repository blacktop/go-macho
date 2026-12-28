package codesign

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/pkg/codesign/types"
)

type testSlot struct {
	kind types.SlotType
	blob []byte
}

func signatureWithSlots(slots ...testSlot) []byte {
	order := binary.BigEndian
	offset := uint32(12 + 8*len(slots))
	index := order.AppendUint32(nil, uint32(types.MAGIC_EMBEDDED_SIGNATURE))
	index = order.AppendUint32(index, 0) // length, which the parser does not use
	index = order.AppendUint32(index, uint32(len(slots)))
	var blobs []byte
	for _, slot := range slots {
		index = order.AppendUint32(index, uint32(slot.kind))
		index = order.AppendUint32(index, offset+uint32(len(blobs)))
		blobs = append(blobs, slot.blob...)
	}
	return append(index, blobs...)
}

func testBlob(magic types.Magic, payload string) []byte {
	blob := binary.BigEndian.AppendUint32(nil, uint32(magic))
	blob = binary.BigEndian.AppendUint32(blob, uint32(8+len(payload)))
	return append(blob, payload...)
}

// testCodeDirectory has the identifier "a", one special slot and two code slots.
func testCodeDirectory(t *testing.T, change func(*types.CdEarliest)) []byte {
	t.Helper()
	hashes := testHashes(3)
	return codeDirectoryWithHashes(t, hashes[:1], hashes[1:], change)
}

// codeDirectoryWithHashes has the identifier "a" and the given hash slots: the
// special ones from the highest slot number down, and then the code ones.
func codeDirectoryWithHashes(
	tb testing.TB, special, code [][]byte, change func(*types.CdEarliest),
) []byte {
	tb.Helper()
	hdr := types.CdEarliest{
		Version: types.EARLIEST_VERSION, IdentOffset: 44,
		HashOffset:    46 + uint32(len(special))*types.HASH_SIZE_SHA256,
		NSpecialSlots: uint32(len(special)), NCodeSlots: uint32(len(code)), CodeLimit: 0x2000,
		HashSize: types.HASH_SIZE_SHA256, HashType: types.HASHTYPE_SHA256, PageSize: 12,
	}
	if change != nil {
		change(&hdr)
	}
	var payload bytes.Buffer
	if err := binary.Write(&payload, binary.BigEndian, hdr); err != nil {
		tb.Fatal(err)
	}
	payload.WriteString("a\x00")
	payload.Write(bytes.Join(special, nil))
	payload.Write(bytes.Join(code, nil))
	return testBlob(types.MAGIC_CODEDIRECTORY, payload.String())
}

// testHashes returns count hashes filled with 1, 2 and so on.
func testHashes(count int) [][]byte {
	hashes := make([][]byte, count)
	for i := range hashes {
		hashes[i] = bytes.Repeat([]byte{byte(i + 1)}, types.HASH_SIZE_SHA256)
	}
	return hashes
}

func parseTestCodeDirectory(t *testing.T) types.CodeDirectory {
	t.Helper()
	cs, err := ParseCodeSignature(signatureWithSlots(
		testSlot{types.CSSLOT_CODEDIRECTORY, testCodeDirectory(t, nil)}))
	if err != nil || len(cs.CodeDirectories) != 1 {
		t.Fatalf("signature = %+v, err = %v", cs, err)
	}
	return cs.CodeDirectories[0]
}

func TestParseCodeDirectorySlots(t *testing.T) {
	cd := parseTestCodeDirectory(t)
	if cd.ID != "a" || len(cd.SpecialSlots) != 1 || len(cd.CodeSlots) != 2 {
		t.Fatalf("code directory = %+v", cd)
	}
	hashes := [][]byte{cd.SpecialSlots[0].Hash, cd.CodeSlots[0].Hash, cd.CodeSlots[1].Hash}
	for i, hash := range hashes {
		if want := bytes.Repeat([]byte{byte(i + 1)}, 32); !bytes.Equal(hash, want) {
			t.Errorf("hash %d = %x, want %x", i, hash, want)
		}
	}
	if cd.CodeSlots[1].Page != 0x1000 {
		t.Errorf("second code slot page = %#x, want 0x1000", cd.CodeSlots[1].Page)
	}
}

func TestParseCodeDirectoryRejectsBadSlots(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*types.CdEarliest)
		want   string
	}{
		{"zero hash size", func(h *types.CdEarliest) { h.HashSize, h.NCodeSlots = 0, 1<<32-1 },
			"hash size 0"},
		{"zero hash size with special slots",
			func(h *types.CdEarliest) { h.HashSize, h.NSpecialSlots = 0, 1<<32-1 }, "hash size 0"},
		{"zero size of unknown hash type",
			func(h *types.CdEarliest) { h.HashSize, h.HashType = 0, 9 }, "hash size 0"},
		{"size of another hash type", func(h *types.CdEarliest) { h.HashSize = 20 },
			"hash size 20 for hash type Sha256"},
		{"one code slot too many", func(h *types.CdEarliest) { h.NCodeSlots = 3 }, "3 code slots"},
		{"code slots wrap 32 bits", func(h *types.CdEarliest) { h.NCodeSlots = 1 << 27 },
			"134217728 code slots"},
		{"special slots before directory", func(h *types.CdEarliest) { h.NSpecialSlots = 3 },
			"3 special slots"},
		{"special slots wrap 32 bits", func(h *types.CdEarliest) { h.NSpecialSlots = 1 << 27 },
			"134217728 special slots"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCodeSignature(signatureWithSlots(
				testSlot{types.CSSLOT_CODEDIRECTORY, testCodeDirectory(t, tc.change)}))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestParseCodeSignatureSkipsOpaqueSlots(t *testing.T) {
	entitlements := testSlot{types.CSSLOT_ENTITLEMENTS,
		testBlob(types.MAGIC_EMBEDDED_ENTITLEMENTS, "<plist/>")}
	for _, kind := range []types.SlotType{
		types.CSSLOT_REP_SPECIFIC, types.CSSLOT_INFOSLOT, types.CSSLOT_RESOURCEDIR,
		types.CSSLOT_APPLICATION, types.CSSLOT_IDENTIFICATIONSLOT, types.CSSLOT_TICKETSLOT,
	} {
		t.Run(kind.String(), func(t *testing.T) {
			cs, err := ParseCodeSignature(signatureWithSlots(
				testSlot{kind, testBlob(types.MAGIC_BLOBWRAPPER, "opaque")}, entitlements))
			if err != nil || len(cs.Errors) != 0 || cs.Entitlements != "<plist/>" {
				t.Fatalf("signature = %+v, err = %v", cs, err)
			}
		})
	}
}

func TestParseCodeSignatureDataSlots(t *testing.T) {
	constraint := func(payload string) []byte {
		return testBlob(types.MAGIC_EMBEDDED_LAUNCH_CONSTRAINT, payload)
	}
	cs, err := ParseCodeSignature(signatureWithSlots(
		testSlot{types.CSSLOT_ENTITLEMENTS_DER,
			testBlob(types.MAGIC_EMBEDDED_ENTITLEMENTS_DER, "der")},
		testSlot{types.CSSLOT_CMS_SIGNATURE, testBlob(types.MAGIC_BLOBWRAPPER, "cms")},
		testSlot{types.CSSLOT_LAUNCH_CONSTRAINT_SELF, constraint("self")},
		testSlot{types.CSSLOT_LAUNCH_CONSTRAINT_PARENT, constraint("parent")},
		testSlot{types.CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE, constraint("responsible")},
		testSlot{types.CSSLOT_LIBRARY_CONSTRAINT, constraint("library")},
		testSlot{types.SlotType(0x999), nil},
	))
	if err != nil {
		t.Fatal(err)
	}
	for want, got := range map[string][]byte{
		"der": cs.EntitlementsDER, "cms": cs.CMSSignature,
		"self": cs.LaunchConstraintsSelf, "parent": cs.LaunchConstraintsParent,
		"responsible": cs.LaunchConstraintsResponsible, "library": cs.LibraryConstraints,
	} {
		if string(got) != want {
			t.Errorf("%s slot = %q", want, got)
		}
	}
	if len(cs.Errors) != 1 {
		t.Errorf("errors = %v, want one for the unknown slot", cs.Errors)
	}

	_, err = ParseCodeSignature(signatureWithSlots(testSlot{
		types.CSSLOT_LIBRARY_CONSTRAINT, testBlob(types.MAGIC_BLOBWRAPPER, "wrong magic")}))
	if err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Errorf("wrong magic error = %v", err)
	}
}

func TestParseCodeSignatureBlobCountPastData(t *testing.T) {
	for _, tc := range []struct {
		count uint32
		want  string
	}{
		{2, "index of 2 blobs takes 16 bytes but the code signature has 8 left"},
		{1<<32 - 1,
			"index of 4294967295 blobs takes 34359738360 bytes but the code signature has 8 left"},
	} {
		signature := signatureWithSlots(testSlot{kind: types.CSSLOT_INFOSLOT})
		binary.BigEndian.PutUint32(signature[8:], tc.count)
		if _, err := ParseCodeSignature(signature); err == nil || err.Error() != tc.want {
			t.Errorf("err = %v, want %q", err, tc.want)
		}
	}
}

// Slots that share a blob would each take the memory that it needs.
func TestParseCodeSignatureSharedBlobs(t *testing.T) {
	for _, slot := range []testSlot{
		{types.CSSLOT_CODEDIRECTORY, testCodeDirectory(t, nil)},
		{types.CSSLOT_ENTITLEMENTS,
			testBlob(types.MAGIC_EMBEDDED_ENTITLEMENTS, strings.Repeat("x", 64))},
	} {
		signature := signatureWithSlots(slot, slot)
		if _, err := ParseCodeSignature(signature); err != nil {
			t.Errorf("%s: %v", slot.kind, err)
		}
		signature = signatureWithSlots(slot, testSlot{kind: slot.kind})
		copy(signature[24:28], signature[16:20]) // the offset of the first blob
		want := fmt.Sprintf("blobs overlap: the first ones take %d bytes of the %d-byte",
			2*len(slot.blob), len(signature))
		if _, err := ParseCodeSignature(signature); err == nil ||
			!strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", slot.kind, err, want)
		}
	}
}

// The blob after a code directory has what its offsets ask for, but they must
// stay in the directory.
func TestParseCodeDirectoryUsesOnlyItsBlob(t *testing.T) {
	next := testSlot{types.CSSLOT_ENTITLEMENTS,
		testBlob(types.MAGIC_EMBEDDED_ENTITLEMENTS, "<plist/>\x00")}
	directory := testCodeDirectory(t, nil)
	past := uint32(len(directory) + 8)
	for name, change := range map[string]func(*types.CdEarliest){
		"":           nil,
		"identifier": func(h *types.CdEarliest) { h.IdentOffset = past },
	} {
		_, err := ParseCodeSignature(signatureWithSlots(
			testSlot{types.CSSLOT_CODEDIRECTORY, testCodeDirectory(t, change)}, next))
		if (err != nil) != (name != "") {
			t.Errorf("%q outside the directory: err = %v", name, err)
		}
	}
}

const testLinkage = "linkage data"

// newestCodeDirectory has the fields of every version, the identifier "a", the
// team "t" and the linkage data, which follow each other.
type newestCodeDirectory struct {
	types.CdEarliest
	types.CdScatter
	types.CdTeamID
	types.CdCodeLimit64
	types.CdExecSeg
	types.CdRuntime
	types.CdLinkage
	Strings [4]byte
	Linkage [len(testLinkage)]byte
}

func parseNewestCodeDirectory(change func(*newestCodeDirectory)) (types.CodeDirectory, error) {
	var cd newestCodeDirectory
	strings := uint32(8 + binary.Size(cd) - len(cd.Strings) - len(cd.Linkage))
	cd.CdEarliest = types.CdEarliest{
		Version: types.SUPPORTS_LINKAGE, IdentOffset: strings, HashOffset: strings,
		HashSize: types.HASH_SIZE_SHA256, HashType: types.HASHTYPE_SHA256,
	}
	cd.TeamOffset = strings + 2
	cd.LinkageOffset, cd.LinkageSize = strings+4, uint32(len(testLinkage))
	copy(cd.Strings[:], "a\x00t\x00")
	copy(cd.Linkage[:], testLinkage)
	change(&cd)

	var payload bytes.Buffer
	if err := binary.Write(&payload, binary.BigEndian, cd); err != nil {
		return types.CodeDirectory{}, err
	}
	cs, err := ParseCodeSignature(signatureWithSlots(testSlot{types.CSSLOT_CODEDIRECTORY,
		testBlob(types.MAGIC_CODEDIRECTORY, payload.String())}))
	if err != nil {
		return types.CodeDirectory{}, err
	}
	return cs.CodeDirectories[0], nil
}

func TestParseNewestCodeDirectory(t *testing.T) {
	cd, err := parseNewestCodeDirectory(func(*newestCodeDirectory) {})
	if err != nil || cd.ID != "a" || cd.TeamID != "t" || string(cd.LinkageData) != testLinkage {
		t.Fatalf("code directory = %+v, err = %v", cd, err)
	}
}

// The blob is at offset 0x14, so every offset here wraps to 4 or less in 32 bits.
func TestParseCodeDirectoryOutsideData(t *testing.T) {
	const wraps = 1<<32 - 0x10
	for _, tc := range []struct {
		name   string
		change func(*newestCodeDirectory)
		want   string
	}{
		{"linkage size", func(cd *newestCodeDirectory) { cd.LinkageSize++ },
			"size 13 exceeds the 12 bytes left"},
		{"largest linkage size", func(cd *newestCodeDirectory) { cd.LinkageSize = 1<<32 - 1 },
			"size 4294967295 exceeds the 12 bytes left"},
		{"linkage", func(cd *newestCodeDirectory) { cd.LinkageOffset = wraps },
			"failed to read SUPPORTS_LINKAGE @ 0x100000004: size 12 exceeds the 0 bytes left"},
		{"scatter", func(cd *newestCodeDirectory) { cd.ScatterOffset = wraps },
			"failed to read SUPPORTS_SCATTER @ 0x100000004: EOF"},
		{"team", func(cd *newestCodeDirectory) { cd.TeamOffset = wraps },
			"failed to read SUPPORTS_TEAMID @ 0x100000004: EOF"},
		{"identifier", func(cd *newestCodeDirectory) { cd.IdentOffset = wraps },
			"failed to read CodeDirectory ID at: 4294967300: EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseNewestCodeDirectory(tc.change)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestPreEncryptSlotsPast255(t *testing.T) {
	const count = 300
	code, preEncrypt := testHashes(count), testHashes(count)
	slices.Reverse(preEncrypt)
	hdr := struct {
		types.CdEarliest
		types.CdScatter
		types.CdTeamID
		types.CdCodeLimit64
		types.CdExecSeg
		types.CdRuntime
	}{}
	start := uint32(8 + binary.Size(hdr))
	hdr.CdEarliest = types.CdEarliest{
		Version: types.SUPPORTS_RUNTIME, IdentOffset: start, HashOffset: start + 2,
		NCodeSlots: count, HashSize: types.HASH_SIZE_SHA256, HashType: types.HASHTYPE_SHA256,
	}
	hdr.PreEncryptOffset = hdr.HashOffset + count*types.HASH_SIZE_SHA256
	var payload bytes.Buffer
	if err := binary.Write(&payload, binary.BigEndian, hdr); err != nil {
		t.Fatal(err)
	}
	payload.WriteString("a\x00")
	payload.Write(bytes.Join(append(code, preEncrypt...), nil))

	cs, err := ParseCodeSignature(signatureWithSlots(testSlot{types.CSSLOT_CODEDIRECTORY,
		testBlob(types.MAGIC_CODEDIRECTORY, payload.String())}))
	if err != nil {
		t.Fatal(err)
	}
	got := cs.CodeDirectories[0].PreEncryptSlots
	if !slices.EqualFunc(got, preEncrypt, bytes.Equal) {
		t.Errorf("%d pre-encrypt slots, want the %d of the signature", len(got), count)
	}
}

func TestCodeSlotPagePast4GiB(t *testing.T) {
	const pageSize = 1 << 30 // so slot 4 is at 4 GiB
	cs, err := ParseCodeSignature(signatureWithSlots(testSlot{types.CSSLOT_CODEDIRECTORY,
		codeDirectoryWithHashes(t, nil, testHashes(6), func(h *types.CdEarliest) {
			h.PageSize = 30
		})}))
	if err != nil {
		t.Fatal(err)
	}
	for i, slot := range cs.CodeDirectories[0].CodeSlots {
		offset := uint64(i) * pageSize
		if want := uint32(min(offset, 1<<32-1)); slot.Page != want {
			t.Errorf("slot %d page = %#x, want %#x", i, slot.Page, want)
		}
		if want := fmt.Sprintf("(File page @0x%04X)", offset); !strings.Contains(slot.Desc, want) {
			t.Errorf("slot %d desc = %q, want %q", i, slot.Desc, want)
		}
	}
}

func TestCodeSlotPageOverflow(t *testing.T) {
	const largest = 1<<32 - 1
	for _, tc := range []struct {
		pageSize uint8
		slots    int
		pages    []uint32
		want     string
	}{
		{62, 3, []uint32{0, largest, largest}, ""},
		{63, 2, []uint32{0, largest}, ""},
		{63, 3, nil, "code slot 2 with page size 2^63 does not fit"},
		{64, 1, []uint32{0}, ""},
		{64, 2, nil, "code slot 1 with page size 2^64 does not fit"},
		{255, 0, nil, ""},
		{255, 1, []uint32{0}, ""},
		{255, 3, nil, "code slot 2 with page size 2^255 does not fit"},
	} {
		t.Run(fmt.Sprintf("%d slots of 2^%d", tc.slots, tc.pageSize), func(t *testing.T) {
			cs, err := ParseCodeSignature(signatureWithSlots(testSlot{types.CSSLOT_CODEDIRECTORY,
				codeDirectoryWithHashes(t, nil, testHashes(tc.slots), func(h *types.CdEarliest) {
					h.PageSize = tc.pageSize
				})}))
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var pages []uint32
			for _, slot := range cs.CodeDirectories[0].CodeSlots {
				pages = append(pages, slot.Page)
			}
			if !slices.Equal(pages, tc.pages) {
				t.Errorf("pages = %#x, want %#x", pages, tc.pages)
			}
		})
	}
}
