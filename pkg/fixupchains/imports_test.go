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
