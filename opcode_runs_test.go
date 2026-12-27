package macho

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/blacktop/go-macho/types"
)

const (
	pointerDown = 1<<64 - 16 // a skip that moves to the previous pointer
	pointerSame = 1<<64 - 8  // a skip that moves nowhere
)

type pointerRunTest struct {
	name   string
	offset uint64
	runs   [][2]uint64 // count and skip
	want   string
	change func(*File)
}

var pointerRunTests = []pointerRunTest{
	{"whole segment", 0, [][2]uint64{{32, 0}}, "", nil},
	{"last pointer", 0xf0, [][2]uint64{{2, 0}}, "", nil},
	{"downwards", 0xf8, [][2]uint64{{32, pointerDown}}, "", nil},
	{"interleaved", 0, [][2]uint64{{15, 8}, {1, 1<<64 - 0xf0}, {16, 8}}, "", nil},
	{"no pointers", 0x200, [][2]uint64{{0, 0}}, "", nil},
	{"one past the end", 0, [][2]uint64{{33, 0}},
		"run of 33 pointers from offset 0x0 with stride 8 overlaps or is outside", nil},
	{"skip past the end", 0, [][2]uint64{{3, 0x78}},
		"run of 3 pointers from offset 0x0 with stride 128 overlaps or is outside", nil},
	{"below the start", 8, [][2]uint64{{3, pointerDown}},
		"run of 3 pointers from offset 0x8 with stride -8 overlaps or is outside", nil},
	{"start outside", 0x100, [][2]uint64{{2, pointerDown}},
		"pointer at offset 0x100 is outside the 0x100 bytes of data in segment __DATA", nil},
	{"start at the largest offset", 1<<64 - 8, [][2]uint64{{2, 0}},
		"pointer at offset 0xfffffffffffffff8 is outside the 0x100 bytes", nil},
	{"standing still", 0, [][2]uint64{{1 << 40, pointerSame}}, "with stride 0 overlaps", nil},
	{"overlapping pointers", 0, [][2]uint64{{0xf0, 1<<64 - 7}}, "with stride 1 overlaps", nil},
	{"stride of the smallest integer", 0, [][2]uint64{{2, 1<<63 - 8}},
		"with stride -9223372036854775808 overlaps or is outside", nil},
	{"largest count", 0, [][2]uint64{{1<<64 - 1, 0}}, "run of 18446744073709551615 pointers", nil},
	{"repeated runs", 0, [][2]uint64{{31, 0}, {31, pointerDown}},
		"run of 31 pointers after runs of 31 does not fit the first 0x100 bytes of segment __DATA",
		nil},
	{"tiny segment", 0, [][2]uint64{{2, 0}}, "pointer at offset 0x0 is outside the 0x4 bytes",
		func(f *File) { f.Segments()[0].Memsz = 4 }},
	{"past the file data", 0, [][2]uint64{{17, 0}}, "is outside the 0x80 bytes of data",
		func(f *File) { f.Segments()[0].Filesz = 0x80 }},
	{"past the end of the file", 0, [][2]uint64{{1 << 40, 0}},
		"run of 1099511627776 pointers ends at offset 0x80000000000 in segment __DATA: " +
			"failed to read its last byte",
		func(f *File) { f.Segments()[0].Memsz, f.Segments()[0].Filesz = 1<<60, 1<<60 }},
	{"file offset overflows", 0, [][2]uint64{{2, 0}}, "overflows",
		func(f *File) { f.Segments()[0].Offset = 1<<64 - 8 }},
	{"caller's address map", 0, [][2]uint64{{33, 0}}, "is outside the 0x100 bytes of data",
		func(f *File) { f.customAddressReader = true }},
}

// opcodes returns opcodes that select the first segment and then do the runs.
func (tc pointerRunTest) opcodes(setSegment, doRun byte) []byte {
	opcodes := binary.AppendUvarint([]byte{setSegment}, tc.offset)
	for _, run := range tc.runs {
		opcodes = append(opcodes, doRun)
		opcodes = binary.AppendUvarint(binary.AppendUvarint(opcodes, run[0]), run[1])
	}
	return opcodes
}

func (tc pointerRunTest) check(t *testing.T, got int, err error) {
	t.Helper()
	if tc.want != "" {
		requireErrorContains(t, err, tc.want)
		return
	}
	var want uint64
	for _, run := range tc.runs {
		want += run[0]
	}
	if err != nil || uint64(got) != want {
		t.Fatalf("%d pointers, err = %v, want %d", got, err, want)
	}
}

func newPointerRunFile(t *testing.T, change func(*File)) *File {
	f := newOpcodeTestFile(t, make([]uint64, 32)...)
	if change != nil {
		change(f)
	}
	return f
}

func TestBindRunBounds(t *testing.T) {
	for _, tc := range pointerRunTests {
		t.Run(tc.name, func(t *testing.T) {
			opcodes := tc.opcodes(types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
				types.BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB)
			binds, err := newPointerRunFile(t, tc.change).
				parseBinds(bytes.NewReader(opcodes), types.BIND_KIND)
			tc.check(t, len(binds), err)
		})
	}
}

func TestRebaseRunBounds(t *testing.T) {
	for _, tc := range pointerRunTests {
		t.Run(tc.name, func(t *testing.T) {
			opcodes := tc.opcodes(types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
				types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB)
			rebases, err := newPointerRunFile(t, tc.change).parseRebase(bytes.NewReader(opcodes))
			tc.check(t, len(rebases), err)
		})
	}
}

// Every segment has its own budget of pointers.
func TestPointerRunsInSeveralSegments(t *testing.T) {
	f := newPointerRunFile(t, nil)
	second := *f.Segments()[0]
	second.Name = "__DATA_CONST"
	f.Loads = append(f.Loads, &second)
	const setSegment = types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB
	const doRun = types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES
	rebases, err := f.parseRebase(bytes.NewReader([]byte{
		setSegment, 0, doRun, 32, setSegment | 1, 0, doRun, 32,
	}))
	if err != nil || len(rebases) != 64 {
		t.Fatalf("%d rebases, err = %v", len(rebases), err)
	}
	_, err = f.parseRebase(bytes.NewReader([]byte{
		setSegment, 0, doRun, 32, setSegment | 1, 0, doRun, 32, setSegment, 0, doRun, 2,
	}))
	requireErrorContains(t, err, "run of 2 pointers after runs of 32 does not fit")
}

func TestThreadedChainBounds(t *testing.T) {
	const stride = uint64(1) << 51
	apply := []byte{types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 0, threadedApply}
	for _, tc := range []struct {
		name    string
		first   uint64
		opcodes []byte
		want    string
	}{
		{"to the last pointer", 31 * stride, apply, ""},
		{"out of the segment", 32 * stride, apply,
			"threaded bind: pointer at offset 0x100 is outside the 0x100 bytes of data"},
		{"same chain again", 1 * stride, bytes.Repeat(apply, 17), "after runs of"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pointers := make([]uint64, 32)
			pointers[0] = tc.first
			_, err := newOpcodeTestFile(t, pointers...).
				parseBinds(bytes.NewReader(tc.opcodes), types.BIND_KIND)
			if tc.want != "" {
				requireErrorContains(t, err, tc.want)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// newOpcodeTestFile32 has one 32-bit segment of size bytes at file offset 0.
// Words past the size are not part of it.
func newOpcodeTestFile32(t *testing.T, size uint64, words ...uint32) *File {
	t.Helper()
	f := newOpcodeTestFile(t)
	f.Magic = types.Magic32
	seg := f.Segments()[0]
	seg.LoadCmd, seg.Memsz, seg.Filesz = types.LC_SEGMENT, size, size
	data := littleEndianWords(words...)
	f.cr = types.NewCustomSectionReader(
		bytes.NewReader(data), &types.VMAddrConverter{}, 0, int64(len(data)))
	return f
}

const wordSentinel = 0x11223344 // after the segment

func TestRebase32BitWidth(t *testing.T) {
	const setSegment = types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB
	const doRun = types.REBASE_OPCODE_DO_REBASE_IMM_TIMES
	for name, words := range map[string][]uint32{
		"data follows": {1, 0x80000002, wordSentinel},
		"file ends":    {1, 0x80000002},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOpcodeTestFile32(t, 8, words...)
			rebases, err := f.parseRebase(bytes.NewReader([]byte{setSegment, 0, doRun | 2}))
			if err != nil || len(rebases) != 2 {
				t.Fatalf("rebases = %+v, err = %v", rebases, err)
			}
			if rebases[0].Value != 1 || rebases[1].Value != 0x80000002 || rebases[1].Offset != 4 {
				t.Errorf("rebases = %+v", rebases)
			}
			_, err = f.parseRebase(bytes.NewReader([]byte{setSegment, 4, doRun | 2}))
			requireErrorContains(t, err, "is outside the 0x8 bytes of data")
		})
	}
	f := newOpcodeTestFile32(t, 8, 1)
	_, err := f.parseRebase(bytes.NewReader([]byte{setSegment, 4, doRun | 1}))
	requireErrorContains(t, err, "failed to read pointer: EOF")
}

// Threaded chains have 8-byte pointers even if the image has 4-byte ones.
func TestThreadedPointerWidth(t *testing.T) {
	const next = uint32(1) << (51 - 32) // in the high word of a pointer
	for _, tc := range []struct {
		name   string
		offset byte
		words  []uint32
		want   string
	}{
		{"file ends", 0, []uint32{0, 0}, ""},
		{"data follows", 0, []uint32{0, 0, wordSentinel}, ""},
		{"end outside the segment", 4, []uint32{0, 0, 0},
			"threaded bind: pointer at offset 0x4 is outside the 0x8 bytes of data"},
		{"next one ends outside the segment", 0, []uint32{0, next, wordSentinel},
			"threaded bind: pointer at offset 0x4 is outside the 0x8 bytes of data"},
		{"file is cut", 0, []uint32{0}, "threaded bind: failed to read pointer: unexpected EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newOpcodeTestFile32(t, 8, tc.words...).parseBinds(bytes.NewReader([]byte{
				types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, tc.offset, threadedApply,
			}), types.BIND_KIND)
			if tc.want != "" {
				requireErrorContains(t, err, tc.want)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Slots that chains used up count in full against runs of 4-byte pointers.
func TestRunsAfterThreadedChain32Bit(t *testing.T) {
	const doRun = types.BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB
	const setSegment = types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB
	for count, want := range map[byte]string{
		2: "", 3: "run of 3 pointers after runs of 1 does not fit the first 0x10 bytes",
	} {
		_, err := newOpcodeTestFile32(t, 16, 0, 0, 0, 0).parseBinds(bytes.NewReader([]byte{
			setSegment, 0, threadedApply, setSegment, 16 - 4*count, doRun, count, 0,
		}), types.BIND_KIND)
		if want != "" {
			requireErrorContains(t, err, want)
		} else if err != nil {
			t.Fatal(err)
		}
	}
}

// Runs of one pointer are checked like longer ones.
func TestSinglePointerRunBounds(t *testing.T) {
	const sentinel = 0x55667788
	file := func() *File {
		f := newOpcodeTestFile(t, 1, 2, sentinel)
		f.Segments()[0].Memsz, f.Segments()[0].Filesz = 0x10, 0x10
		return f
	}
	for _, tc := range []struct {
		name   string
		offset uint64
		want   string
	}{
		{"last pointer", 8, ""},
		{"after the segment", 0x10, "pointer at offset 0x10 is outside the 0x10 bytes of data"},
		{"end outside the segment", 9, "pointer at offset 0x9 is outside the 0x10 bytes of data"},
		{"below the start", 1<<64 - 8, "pointer at offset 0xfffffffffffffff8 is outside"},
	} {
		run := pointerRunTest{offset: tc.offset, runs: [][2]uint64{{1, 0}}, want: tc.want}
		t.Run("rebase "+tc.name, func(t *testing.T) {
			rebases, err := file().parseRebase(bytes.NewReader(run.opcodes(
				types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
				types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB)))
			run.check(t, len(rebases), err)
		})
		t.Run("bind "+tc.name, func(t *testing.T) {
			binds, err := file().parseBinds(bytes.NewReader(run.opcodes(
				types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
				types.BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB)), types.BIND_KIND)
			run.check(t, len(binds), err)
		})
	}

	// The first run uses up the segment.
	_, err := file().parseRebase(bytes.NewReader([]byte{
		types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 0,
		types.REBASE_OPCODE_DO_REBASE_IMM_TIMES | 2,
		types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB, 1, 0,
	}))
	requireErrorContains(t, err, "pointer at offset 0x10 is outside the 0x10 bytes of data")
}

// dyld does not read a pointer that it binds, so that one needs no file data.
func TestBindInZeroFill(t *testing.T) {
	const memory, data = 0x20, 0x10
	for offset, want := range map[byte]string{
		data: "", memory - 8: "",
		memory - 7: "segment __DATA: pointer at offset 0x19 is outside the 0x20 bytes",
	} {
		f := newOpcodeTestFile(t, 1, 2)
		f.Segments()[0].Memsz, f.Segments()[0].Filesz = memory, data
		binds, err := f.parseBinds(bytes.NewReader([]byte{
			types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, offset, types.BIND_OPCODE_DO_BIND,
		}), types.BIND_KIND)
		if want != "" {
			requireErrorContains(t, err, want)
		} else if err != nil || len(binds) != 1 || binds[0].SegOffset != uint64(offset) {
			t.Errorf("offset %#x: binds = %+v, err = %v", offset, binds, err)
		}
		_, err = f.parseRebase(bytes.NewReader([]byte{
			types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, offset,
			types.REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1,
		}))
		requireErrorContains(t, err, "is outside the 0x10 bytes of data in segment __DATA")
	}
}

// The second pointer of the segment would be at address 0.
func TestPointerRunAddressWraps(t *testing.T) {
	for count, want := range map[uint64]string{
		1: "", 2: "0x10 bytes at address 0xfffffffffffffff8 are past the largest address",
	} {
		run := pointerRunTest{runs: [][2]uint64{{count, 0}}, want: want}
		f := newOpcodeTestFile(t, 1, 2)
		seg := f.Segments()[0]
		seg.Addr, seg.Memsz, seg.Filesz = 1<<64-8, 0x10, 0x10
		rebases, err := f.parseRebase(bytes.NewReader(run.opcodes(
			types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
			types.REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB)))
		run.check(t, len(rebases), err)
		binds, err := f.parseBinds(bytes.NewReader(run.opcodes(
			types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
			types.BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB)), types.BIND_KIND)
		run.check(t, len(binds), err)
	}
}
