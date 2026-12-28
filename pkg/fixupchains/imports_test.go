package fixupchains

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/blacktop/go-macho/types"
)

// newTestImports returns unparsed fixups with the given import table and
// symbol pool, and no segments.
func newTestImports(
	tb testing.TB, format ImportFormat, count uint32, table any, pool string,
) *DyldChainedFixups {
	tb.Helper()
	const importsOffset = 32 // the header and an empty dyld_chained_starts_in_image
	hdr := DyldChainedFixupsHeader{
		StartsOffset: 28, ImportsOffset: importsOffset,
		SymbolsOffset: importsOffset + uint32(binary.Size(table)),
		ImportsCount:  count, ImportsFormat: format,
	}
	var payload bytes.Buffer
	for _, value := range []any{hdr, uint32(0), table, []byte(pool)} {
		if err := binary.Write(&payload, binary.LittleEndian, value); err != nil {
			tb.Fatal(err)
		}
	}
	return NewChainedFixups(
		bytes.NewReader(payload.Bytes()), new(types.MachoReader), binary.LittleEndian)
}

// importFormats has a table for each format with entries whose names are at the
// given offsets, and the imports it describes apart from their names.
var importFormats = []struct {
	format ImportFormat
	table  func(names ...uint32) any
	addend uint64
}{
	{DC_IMPORT, func(names ...uint32) any {
		table := make([]DyldChainedImport, len(names))
		for i, name := range names {
			table[i] = DyldChainedImport(name<<9 | 1<<8 | 3)
		}
		return table
	}, 0},
	{DC_IMPORT_ADDEND, func(names ...uint32) any {
		table := make([]DyldChainedImportAddend, len(names))
		for i, name := range names {
			table[i] = DyldChainedImportAddend{DyldChainedImport(name<<9 | 1<<8 | 3), 0x44}
		}
		return table
	}, 0x44},
	{DC_IMPORT_ADDEND64, func(names ...uint32) any {
		table := make([]DyldChainedImportAddend64, len(names))
		for i, name := range names {
			table[i] = DyldChainedImportAddend64{
				DyldChainedImport64(uint64(name)<<32 | 1<<16 | 3), 1 << 40}
		}
		return table
	}, 1 << 40},
}

func TestParseImportFormats(t *testing.T) {
	const pool = "\x00_a\x00_long_name\x00"
	for _, tc := range importFormats {
		t.Run(fmt.Sprint(tc.format), func(t *testing.T) {
			// The third name is the end of the second one.
			table := tc.table(4, 1, 9, 0)
			dcf, err := newTestImports(t, tc.format, 4, table, pool).Parse()
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"_long_name", "_a", "_name", ""}
			if len(dcf.Imports) != len(want) {
				t.Fatalf("imports = %v, want %q", dcf.Imports, want)
			}
			type fields struct {
				name    string
				ordinal int
				weak    bool
				addend  uint64
			}
			for i, imp := range dcf.Imports {
				got := fields{imp.Name, imp.LibOrdinal(), imp.WeakImport(), imp.Addend()}
				if want := (fields{want[i], 3, true, tc.addend}); got != want {
					t.Errorf("import %d = %+v, want %+v", i, got, want)
				}
			}
		})
	}
}

func TestParseImportsTruncated(t *testing.T) {
	for _, tc := range importFormats {
		size := binary.Size(tc.table(0))
		for _, bad := range []struct {
			name, pool string
			count      uint32
			table      any
			want       string
		}{
			{"unterminated name", "_a\x00_b", 2, tc.table(0, 3),
				fmt.Sprintf("failed to read string at: %d: EOF", 32+2*size+3)},
			{"name at the end of the pool", "_a\x00", 1, tc.table(3),
				fmt.Sprintf("failed to read string at: %d: EOF", 32+size+3)},
			{"name past the pool", "_a\x00", 1, tc.table(0x1000),
				fmt.Sprintf("failed to read string at: %d: EOF", 32+size+0x1000)},
			{"empty pool", "", 1, tc.table(0),
				fmt.Sprintf("failed to read string at: %d: EOF", 32+size)},
			{"table without entries", "", 1, tc.table(),
				fmt.Sprintf("1 imports take %d bytes but the payload has 0 left", size)},
			{"table cut short", "", 3, tc.table(0, 0),
				fmt.Sprintf("3 imports take %d bytes but the payload has %d left",
					3*size, 2*size)},
			{"largest count", "", 1<<32 - 1, tc.table(0),
				fmt.Sprintf("4294967295 imports take %d bytes but the payload has %d left",
					(1<<32-1)*uint64(size), size)},
		} {
			t.Run(fmt.Sprintf("%d %s", tc.format, bad.name), func(t *testing.T) {
				dcf := newTestImports(t, tc.format, bad.count, bad.table, bad.pool)
				_, err := dcf.Parse()
				if want := "failed to parse imports: " + bad.want; err == nil || err.Error() != want {
					t.Fatalf("err = %v, want %q", err, want)
				}
			})
		}
	}
}

func TestParseImportsSymbolsOutsidePayload(t *testing.T) {
	dcf := newTestImports(t, DC_IMPORT, 1, []DyldChainedImport{0}, "_a\x00")
	if err := dcf.ParseStarts(); err != nil {
		t.Fatal(err)
	}
	dcf.SymbolsOffset = 0x1000
	err := dcf.EnsureImports()
	if want := "failed to read string at: 4096: EOF"; err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

func TestLibOrdinals(t *testing.T) {
	for raw, want := range map[uint32]int{
		0: 0, 1: 1, 127: 127, 128: 128, 200: 200, 0xF0: 240,
		0xF1: -15, 0xFD: -3, 0xFE: -2, 0xFF: -1,
	} {
		imp := DyldChainedImport(1<<9 | 1<<8 | raw)
		if got := imp.LibOrdinal(); got != want {
			t.Errorf("8-bit ordinal %#x = %d, want %d", raw, got, want)
		}
		if got := (DyldChainedImportAddend{Import: imp}).LibOrdinal(); got != want {
			t.Errorf("8-bit ordinal %#x with addend = %d, want %d", raw, got, want)
		}
	}
	for raw, want := range map[uint64]int{
		0: 0, 0xF1: 241, 0x7FFF: 32767, 0x8000: 32768, 0xFFF0: 65520, 0xFFF1: -15, 0xFFFF: -1,
	} {
		imp := DyldChainedImport64(1<<32 | 1<<16 | raw)
		if got := imp.LibOrdinal(); got != want {
			t.Errorf("16-bit ordinal %#x = %d, want %d", raw, got, want)
		}
		if got := (DyldChainedImportAddend64{Import: imp}).LibOrdinal(); got != want {
			t.Errorf("16-bit ordinal %#x with addend = %d, want %d", raw, got, want)
		}
	}
}

func TestUnknownImportsFormat(t *testing.T) {
	for _, format := range []ImportFormat{0, 4} {
		_, err := newTestImports(t, format, 1, []DyldChainedImport{0}, "\x00").Parse()
		want := fmt.Sprintf("failed to parse imports: unknown imports format %d", format)
		if err == nil || err.Error() != want {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
	if _, err := newTestImports(t, 0, 0, []DyldChainedImport{}, "").Parse(); err != nil {
		t.Errorf("no imports: %v", err)
	}
}

func TestIsBind(t *testing.T) {
	const bind, auth = uint64(1) << 62, uint64(1) << 63
	const bind64, minusTwo = uint64(1) << 63, uint64(0x7FFFE) << 32
	for _, tc := range []struct {
		name         string
		format       DCPtrKind
		raw          uint64
		importAddend int32
		want         int64
		ok           bool
	}{
		{"arm64e", DYLD_CHAINED_PTR_ARM64E, bind | minusTwo | 1, 0x10, 0xe, true},
		{"arm64e negative", DYLD_CHAINED_PTR_ARM64E, bind | 1, -8, -8, true},
		// The bits of the addend are the diversity 0xFFFE here.
		{"arm64e auth", DYLD_CHAINED_PTR_ARM64E, bind | auth | 0xFFFE<<32 | 1, 0x10, 0x10, true},
		{"arm64e zero bits", DYLD_CHAINED_PTR_ARM64E_USERLAND, bind | 1<<16 | 1, 4, 4, true},
		{"userland24", DYLD_CHAINED_PTR_ARM64E_USERLAND24, bind | 3<<32 | 1, 0x10, 0x13, true},
		{"userland24 auth", DYLD_CHAINED_PTR_ARM64E_USERLAND24, bind | auth | 1, 0x10, 0x10, true},
		{"userland24 ordinal", DYLD_CHAINED_PTR_ARM64E_USERLAND24, bind | 1<<16 | 1, 0, 0, false},
		{"arm64e ordinal", DYLD_CHAINED_PTR_ARM64E, bind | auth | 2, 0, 0, false},
		{"arm64e rebase", DYLD_CHAINED_PTR_ARM64E, auth | 1, 0, 0, false},
		{"64", DYLD_CHAINED_PTR_64, bind64 | 0xFF<<24 | 1, 1, 0x100, true},
		{"64 rebase", DYLD_CHAINED_PTR_64_OFFSET, 1, 0, 0, false},
		{"32", DYLD_CHAINED_PTR_32, 1<<31 | 5<<20 | 1, 0x10, 0x15, true},
		{"kernel cache", DYLD_CHAINED_PTR_64_KERNEL_CACHE, bind64 | 1, 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dcf := newTestImports(t, DC_IMPORT_ADDEND, 2, []DyldChainedImportAddend{
				{}, {DyldChainedImport(1 << 9), tc.importAddend}}, "\x00_a\x00")
			if err := dcf.ParseStarts(); err != nil {
				t.Fatal(err)
			}
			dcf.PointerFormat = tc.format
			imp, addend, ok := dcf.IsBind(tc.raw)
			if ok != tc.ok || addend != tc.want || ok && imp.Name != "_a" {
				t.Fatalf("bind = %v, %d, %t, want _a, %d, %t", imp, addend, ok, tc.want, tc.ok)
			}
		})
	}
}

// newBoundChains has one arm64e page with an authenticated bind of the import _x
// at 8, whose import table entry has the addend 123.
func newBoundChains(t *testing.T, format ImportFormat) (dcf *DyldChainedFixups, bind uint64) {
	t.Helper()
	const importsOffset = 28 + 8 + 24 // the header, the image and the segment starts
	bind = 1<<63 | 1<<62
	var payload bytes.Buffer
	for _, value := range []any{
		DyldChainedFixupsHeader{StartsOffset: 28, ImportsOffset: importsOffset,
			SymbolsOffset: importsOffset + 8, ImportsCount: 1, ImportsFormat: format},
		uint32(1), uint32(8),
		DyldChainedStartsInSegment{Size: startsSize(1), PageSize: 0x1000,
			PointerFormat: DYLD_CHAINED_PTR_ARM64E, PageCount: 1},
		DCPtrStart(8), DyldChainedImportAddend{AddendVal: 123}, []byte("_x\x00"),
	} {
		if err := binary.Write(&payload, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	image := binary.LittleEndian.AppendUint64(make([]byte, 8), bind)
	var reader types.MachoReader = types.NewCustomSectionReader(
		bytes.NewReader(image), nil, 0, int64(len(image)))
	return NewChainedFixups(bytes.NewReader(payload.Bytes()), &reader, binary.LittleEndian), bind
}

// requireBind checks that raw is a bind of the import that newBoundChains has.
func requireBind(t *testing.T, dcf *DyldChainedFixups, raw uint64) {
	t.Helper()
	imp, addend, ok := dcf.IsBind(raw)
	if !ok || imp.Name != "_x" || addend != 123 {
		t.Errorf("bind = %v, %d, %t, want _x, 123", imp, addend, ok)
	}
}

func TestIsBindBeforeAndAfterParse(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(fmt.Sprintf("early %t", early), func(t *testing.T) {
			dcf, raw := newBoundChains(t, DC_IMPORT_ADDEND)
			if early {
				requireBind(t, dcf, raw)
			}
			if _, err := dcf.Parse(); err != nil {
				t.Fatal(err)
			}
			requireBind(t, dcf, raw)
			fixups := dcf.Starts[0].Fixups
			if len(dcf.Imports) != 1 || len(fixups) != 1 || fixups[0].(Bind).Name() != "_x" {
				t.Errorf("imports = %v, fixups = %v, want one of _x", dcf.Imports, fixups)
			}
		})
	}
}

func TestIsBindUnknownImportsFormat(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(fmt.Sprintf("early %t", early), func(t *testing.T) {
			dcf, raw := newBoundChains(t, 4)
			if early {
				if imp, _, ok := dcf.IsBind(raw); ok {
					t.Errorf("bind before Parse = %v", imp)
				}
			}
			_, err := dcf.Parse()
			const want = "failed to parse imports: unknown imports format 4"
			if err == nil || err.Error() != want {
				t.Errorf("err = %v, want %q", err, want)
			}
			if imp, _, ok := dcf.IsBind(raw); ok {
				t.Errorf("bind after Parse = %v", imp)
			}
		})
	}
}

func BenchmarkParseImports(b *testing.B) {
	const count = 10_000
	var pool bytes.Buffer
	table := make([]DyldChainedImport, count)
	for i := range table {
		table[i] = DyldChainedImport(pool.Len()<<9 | 1)
		fmt.Fprintf(&pool, "_imported_symbol_%d\x00", i)
	}
	dcf := newTestImports(b, DC_IMPORT, count, table, pool.String())
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		dcf.importsParsed = false
		dcf.Imports = nil
		if _, err := dcf.Parse(); err != nil {
			b.Fatal(err)
		}
	}
}
