package codesign

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"

	"github.com/blacktop/go-macho/pkg/codesign/types"
)

func signatureWithHashes(tb testing.TB, special, code [][]byte) []byte {
	tb.Helper()
	return signatureWithSlots(testSlot{types.CSSLOT_CODEDIRECTORY,
		codeDirectoryWithHashes(tb, special, code, nil)})
}

func BenchmarkParseCodeSignature(b *testing.B) {
	const slots = 25_600 // a 100 MiB binary with 4 KiB pages
	data := signatureWithHashes(b, testHashes(7), testHashes(slots))
	b.Run(fmt.Sprintf("slots=%d", slots), func(b *testing.B) {
		b.ReportAllocs()
		for n := 0; n < b.N; n++ {
			if _, err := ParseCodeSignature(data); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestSpecialSlotsMatchTheirBytes(t *testing.T) {
	special := testHashes(4) // slots 4 to 1
	special[1] = make([]byte, types.HASH_SIZE_SHA256)
	special[2] = types.EmptySha256ReqSlot
	want := make([]types.SpecialSlot, len(special))
	for i, value := range []string{
		fmt.Sprintf("%x", special[0]), "Not Bound", "Empty Requirement Set",
		fmt.Sprintf("%x", special[3]),
	} {
		slot := uint32(len(special) - i)
		name := types.SlotType(slot).String() + ":"
		want[i] = types.SpecialSlot{Index: slot, Hash: special[i],
			Desc: fmt.Sprintf("Special Slot   %d %-22v %s", slot, name, value)}
	}

	cs, err := ParseCodeSignature(signatureWithHashes(t, special, nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := cs.CodeDirectories[0].SpecialSlots; !reflect.DeepEqual(got, want) {
		t.Errorf("special slots = %+v\nwant %+v", got, want)
	}
}

func TestCodeSlotsMatchTheirBytes(t *testing.T) {
	const nullPage = 3
	code := testHashes(20)
	code[nullPage] = types.NULL_PAGE_SHA256_HASH
	want := make([]types.CodeSlot, len(code))
	for i, hash := range code {
		value := fmt.Sprintf("%x", hash)
		if i == nullPage {
			value = "NULL PAGE HASH"
		}
		page := uint32(i) * 0x1000
		want[i] = types.CodeSlot{Index: uint32(i), Page: page, Hash: hash,
			Desc: fmt.Sprintf("Slot   %d (File page @0x%04X):\t%s", i, page, value)}
	}

	cs, err := ParseCodeSignature(signatureWithHashes(t, testHashes(1), code))
	if err != nil {
		t.Fatal(err)
	}
	if got := cs.CodeDirectories[0].CodeSlots; !reflect.DeepEqual(got, want) {
		t.Errorf("code slots = %+v\nwant %+v", got, want)
	}
}

func TestCodeSlotDescMatchesFormat(t *testing.T) {
	null := types.NULL_PAGE_SHA256_HASH
	for _, page := range []uint64{
		0, 0xa, 0xfff, 0x1000, 0xffff, 0x10000, 0xabcdef, 1<<32 - 1, 1 << 32, 0x123456789000,
	} {
		slot := &types.CodeSlot{Index: uint32(page / 7), Hash: null}
		// Only a SHA-256 directory can have the SHA-256 of a null page.
		cd := &types.CodeDirectory{}
		cd.Header.HashType = types.HASHTYPE_SHA256_TRUNCATED
		want := fmt.Sprintf("Slot   %d (File page @0x%04X):\t%x", slot.Index, page, null)
		if got := string(appendCodeSlotDesc(nil, cd, slot, page)); got != want {
			t.Errorf("desc = %q, want %q", got, want)
		}
	}
}

func TestHashSlotsDoNotOverlap(t *testing.T) {
	cs, err := ParseCodeSignature(signatureWithHashes(t, testHashes(2), testHashes(2)))
	if err != nil {
		t.Fatal(err)
	}
	cd := cs.CodeDirectories[0]
	hashes := [][]byte{
		cd.SpecialSlots[0].Hash, cd.SpecialSlots[1].Hash, cd.CodeSlots[0].Hash, cd.CodeSlots[1].Hash,
	}
	for i, hash := range hashes {
		if cap(hash) != types.HASH_SIZE_SHA256 {
			t.Errorf("hash %d has capacity %d", i, cap(hash))
		}
		_ = append(hash, 0xff)
	}
	for i, want := range append(testHashes(2), testHashes(2)...) {
		if !bytes.Equal(hashes[i], want) {
			t.Errorf("hash %d = %x after appending to the others, want %x", i, hashes[i], want)
		}
	}
}

func TestHashSlotsHaveExactCapacity(t *testing.T) {
	for _, count := range []int{1, 20, 100} {
		cs, err := ParseCodeSignature(signatureWithHashes(t, testHashes(count), testHashes(count)))
		if err != nil {
			t.Fatal(err)
		}
		cd := cs.CodeDirectories[0]
		if len(cd.SpecialSlots) != count || cap(cd.SpecialSlots) != count {
			t.Errorf("special slots len/cap = %d/%d, want %d",
				len(cd.SpecialSlots), cap(cd.SpecialSlots), count)
		}
		if len(cd.CodeSlots) != count || cap(cd.CodeSlots) != count {
			t.Errorf("code slots len/cap = %d/%d, want %d",
				len(cd.CodeSlots), cap(cd.CodeSlots), count)
		}
	}
}

func TestCodeDirectoryWithoutHashSlots(t *testing.T) {
	cs, err := ParseCodeSignature(signatureWithHashes(t, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cd := cs.CodeDirectories[0]; cd.SpecialSlots != nil || cd.CodeSlots != nil {
		t.Errorf("slots = %v, %v, want nil", cd.SpecialSlots, cd.CodeSlots)
	}
}
