package codesign

import (
	"bytes"
	"encoding/binary"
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
