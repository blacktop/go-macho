package macho

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/blacktop/go-macho/pkg/trie"
	"github.com/blacktop/go-macho/types"
)

func requireSymbols(t *testing.T, f *File, addr uint64, want ...string) {
	t.Helper()
	symbols, err := f.FindAddressSymbols(addr)
	if len(want) == 0 {
		requireErrorContains(t, err, fmt.Sprintf("not found in macho symtab for addr %#x", addr))
	} else if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, symbol := range symbols {
		if symbol.Value != addr {
			t.Errorf("symbol %s at %#x returned for %#x", symbol.Name, symbol.Value, addr)
		}
		got = append(got, symbol.Name)
	}
	if !slices.Equal(got, want) {
		t.Errorf("symbols at %#x = %q, want %q", addr, got, want)
	}
}

func TestFindAddressSymbolsKeepsTableOrder(t *testing.T) {
	f := &File{Symtab: &Symtab{Syms: []Symbol{
		{Name: "z", Value: 0x20}, {Name: "undefined"}, {Name: "b", Value: 0x10},
		{Name: "a", Value: 0x20, Sect: 3}, {Name: "last", Value: 1<<64 - 1}, {Name: "m", Value: 0x20},
	}}}
	requireSymbols(t, f, 0x20, "z", "a", "m")
	requireSymbols(t, f, 0x10, "b")
	requireSymbols(t, f, 0, "undefined")
	requireSymbols(t, f, 1<<64-1, "last")
	requireSymbols(t, f, 0x18)
	if symbols, _ := f.FindAddressSymbols(0x20); symbols[1] != f.Symtab.Syms[3] {
		t.Errorf("symbol = %+v, want %+v", symbols[1], f.Symtab.Syms[3])
	}
}

func TestFindAddressSymbolsWithoutSymbols(t *testing.T) {
	_, err := (&File{}).FindAddressSymbols(0x10)
	requireErrorContains(t, err, "missing symbol table")
	requireSymbols(t, &File{Symtab: &Symtab{}}, 0)
}

func TestFindAddressSymbolsSeesTableChanges(t *testing.T) {
	f := &File{Symtab: &Symtab{Syms: make([]Symbol, 1, 4)}}
	f.Symtab.Syms[0] = Symbol{Name: "a", Value: 0x10}
	requireSymbols(t, f, 0x10, "a")

	f.Symtab.Syms = append(f.Symtab.Syms, Symbol{Name: "b", Value: 0x10}) // in place
	requireSymbols(t, f, 0x10, "a", "b")
	f.Symtab.Syms[0].Name = "renamed"
	requireSymbols(t, f, 0x10, "renamed", "b")
	f.Symtab.Syms = []Symbol{{Name: "c", Value: 0x20}, {Name: "d", Value: 0x10}} // same length
	requireSymbols(t, f, 0x10, "d")
	f.Symtab = &Symtab{Syms: []Symbol{{Name: "e", Value: 0x10}, {Name: "f", Value: 0x10}}}
	requireSymbols(t, f, 0x10, "e", "f")
	f.Symtab.Syms = nil
	requireSymbols(t, f, 0x10)
}

func linkEditDataOfSize(size int) LinkEditData {
	return LinkEditData{LinkEditDataCmd: types.LinkEditDataCmd{Size: uint32(size)}}
}

func TestFindAddressSymbolsAppendsExports(t *testing.T) {
	f := &File{
		FileTOC: FileTOC{Loads: loads{&DyldExportsTrie{linkEditDataOfSize(1)}}},
		Symtab:  &Symtab{Syms: []Symbol{{Name: "_local", Value: 0x10, Sect: 1}}},
		exp: []trie.TrieExport{
			{Name: "_z", Address: 0x10}, {Name: "_only", Address: 0x20}, {Name: "_a", Address: 0x10},
		},
	}
	requireSymbols(t, f, 0x10, "_local", "_z", "_a")
	requireSymbols(t, f, 0x30)
	want := []Symbol{{Name: "_only", Value: 0x20}}
	if symbols, err := f.FindAddressSymbols(0x20); err != nil || !reflect.DeepEqual(symbols, want) {
		t.Errorf("exported symbols = %+v, %v, want %+v", symbols, err, want)
	}

	// An unreadable trie is an error even where the symbol table has a symbol.
	f.exp = nil
	f.cr = types.NewCustomSectionReader(bytes.NewReader(nil), &types.VMAddrConverter{}, 0, 0)
	_, err := f.FindAddressSymbols(0x10)
	requireErrorContains(t, err, "failed to get exports")
}

// Callers get the slices that the lookups index, so they can sort them in place.
func TestAddressLookupsSeeReorderedItems(t *testing.T) {
	f := &File{
		FileTOC: FileTOC{
			Loads: loads{&DyldExportsTrie{linkEditDataOfSize(1)}},
		},
		Symtab: &Symtab{Syms: []Symbol{
			{Name: "c", Value: 0x10}, {Name: "b", Value: 0x20}, {Name: "a", Value: 0x10},
		}},
		exp: []trie.TrieExport{{Name: "_z", Address: 0x10}, {Name: "_y", Address: 0x20}},
	}
	f.setFunctions([]types.Function{
		{StartAddr: 0x10, EndAddr: 0x20}, {StartAddr: 0x20, EndAddr: 0x60},
		{StartAddr: 0x60, EndAddr: 0x68},
	})
	want := slices.Clone(f.functions)
	requireFunctions := func() {
		t.Helper()
		for addr := uint64(0); addr < 0x70; addr++ {
			wantFn, found := firstFunctionContaining(want, addr)
			if got, err := f.GetFunctionForVMAddr(addr); got != wantFn || (err == nil) != found {
				t.Errorf("function at %#x = %+v, %v, want %+v", addr, got, err, wantFn)
			}
		}
	}
	requireSymbols(t, f, 0x10, "c", "a", "_z")
	requireSymbols(t, f, 0x20, "b", "_y")
	requireFunctions()

	exports, err := f.DyldExports()
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(exports)
	slices.SortFunc(f.Symtab.Syms, func(a, b Symbol) int { return strings.Compare(a.Name, b.Name) })
	slices.Reverse(f.GetFunctions())
	requireSymbols(t, f, 0x10, "a", "c", "_z")
	requireSymbols(t, f, 0x20, "b", "_y")
	requireFunctions()
}

func newExportsFile(trieData []byte) *File {
	return &File{
		FileTOC: FileTOC{Loads: loads{&DyldExportsTrie{linkEditDataOfSize(len(trieData))}}},
		Symtab:  &Symtab{},
		cr: types.NewCustomSectionReader(bytes.NewReader(trieData), &types.VMAddrConverter{},
			0, int64(len(trieData))),
	}
}

// oneExportTrie exports _a at 0x10.
var oneExportTrie = []byte{0x00, 0x01, 0x5f, 0x61, 0x00, 0x06, 0x02, 0x00, 0x10, 0x00}

func TestFindAddressSymbolsSeesEditedExports(t *testing.T) {
	f := newExportsFile(oneExportTrie)
	requireSymbols(t, f, 0x10, "_a")

	exports, err := f.DyldExports()
	if err != nil {
		t.Fatal(err)
	}
	exports[0].Address = 0x20
	requireSymbols(t, f, 0x20, "_a")
	requireSymbols(t, f, 0x10)
}

func newFunctionStartsFile(deltas []byte) *File {
	return &File{
		FileTOC: FileTOC{ByteOrder: binary.LittleEndian,
			Loads: loads{&FunctionStarts{linkEditDataOfSize(len(deltas))}}},
		cr: types.NewCustomSectionReader(bytes.NewReader(deltas), &types.VMAddrConverter{},
			0, int64(len(deltas))),
	}
}

func getFunctions(f *File) []types.Function { return f.GetFunctions() }

func generateStarts(f *File) []types.Function {
	funcs, _ := f.GenerateFunctionStarts()
	return funcs
}

func TestGetFunctionForVMAddrSeesEditedFunctions(t *testing.T) {
	deltas := []byte{16, 16, 16, 0} // [16, 32) and [32, 48)
	for _, tc := range []struct {
		name   string
		parse  []byte // if set, the caller parses this before the first lookup
		expose func(*File) []types.Function
	}{
		{name: "parsed by the caller", parse: deltas, expose: getFunctions},
		{name: "parsed by the lookup", expose: getFunctions},
		{name: "GenerateFunctionStarts", expose: generateStarts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFunctionStartsFile(deltas)
			if tc.parse != nil {
				f.GetFunctions(tc.parse...)
			}
			if fn, err := f.GetFunctionForVMAddr(16); err != nil || fn.EndAddr != 32 {
				t.Fatalf("function at 16 = %+v, %v", fn, err)
			}
			tc.expose(f)[0].EndAddr = 40 // overlaps the second function
			want := types.Function{StartAddr: 16, EndAddr: 40}
			if fn, err := f.GetFunctionForVMAddr(36); err != nil || fn != want {
				t.Errorf("function at 36 = %+v, %v, want %+v", fn, err, want)
			}
		})
	}
}

// Copies of a FileTOC share its functions, so a caller can change the functions
// of one file through another.
func TestGetFunctionForVMAddrSeesFunctionsEditedThroughCopy(t *testing.T) {
	swap := func(funcs []types.Function) { funcs[0], funcs[1] = funcs[1], funcs[0] }
	overlap := func(funcs []types.Function) { funcs[0].EndAddr = 40 }
	for _, tc := range []struct {
		name   string
		expose func(*File) []types.Function
		edit   func([]types.Function)
		addr   uint64
		want   types.Function
	}{
		{"GetFunctions swap", getFunctions, swap, 16, types.Function{StartAddr: 16, EndAddr: 32}},
		{"GetFunctions overlap", getFunctions, overlap, 36,
			types.Function{StartAddr: 16, EndAddr: 40}},
		{"GenerateFunctionStarts swap", generateStarts, swap, 16,
			types.Function{StartAddr: 16, EndAddr: 32}},
		{"GenerateFunctionStarts overlap", generateStarts, overlap, 36,
			types.Function{StartAddr: 16, EndAddr: 40}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFunctionStartsFile([]byte{16, 16, 16, 0}) // [16, 32) and [32, 48)
			if fn, err := f.GetFunctionForVMAddr(16); err != nil || fn.EndAddr != 32 {
				t.Fatalf("function at 16 = %+v, %v", fn, err)
			}
			other := &File{FileTOC: f.FileTOC}
			tc.edit(tc.expose(other))
			for name, file := range map[string]*File{"original": f, "copy": other} {
				if fn, err := file.GetFunctionForVMAddr(tc.addr); err != nil || fn != tc.want {
					t.Errorf("%s: function at %d = %+v, %v, want %+v",
						name, tc.addr, fn, err, tc.want)
				}
			}
		})
	}
}

// Lookups parse truncated function starts again each time, so they must not
// write to the file. Only -race sees it if they do.
func TestFunctionLookupsRunConcurrentlyOnTruncatedStarts(t *testing.T) {
	const dataOffset = types.FileHeaderSize64 + 16
	image, _ := machOImage(t, types.FileHeader{Type: types.MH_EXECUTE}, dataOffset+1,
		types.LinkEditDataCmd{LoadCmd: types.LC_FUNCTION_STARTS, Len: 16,
			Offset: dataOffset, Size: 1})
	image[dataOffset] = 0x80 // the first delta continues past the end
	f, err := NewFile(bytes.NewReader(image))
	if err != nil {
		t.Fatal(err)
	}
	requireMiss := func() {
		if fn, err := f.GetFunctionForVMAddr(16); err == nil {
			t.Errorf("function at 16 = %+v", fn)
		}
	}
	requireMiss()
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			requireMiss()
		}()
	}
	group.Wait()
}

// Only a caller that can have the slices makes the lookups scan them.
func TestInternalReadsDoNotExposeSlices(t *testing.T) {
	f := newExportsFile(oneExportTrie)
	f.setFunctions([]types.Function{{StartAddr: 0x10, EndAddr: 0x20}})
	requireSymbols(t, f, 0x10, "_a")
	if _, err := f.GetFunctionForVMAddr(0x10); err != nil {
		t.Fatal(err)
	}
	if _, err := f.GetFunctionsForRange(0x10, 0x20); err != nil {
		t.Fatal(err)
	}
	if err := f.Enrich(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.createExportsTree(0); err != nil {
		t.Fatal(err)
	}
	if f.exportsExposed.Load() || f.functionsExposed.Load() {
		t.Errorf("exposed: exports = %t, functions = %t",
			f.exportsExposed.Load(), f.functionsExposed.Load())
	}
}

func TestAddressLookupsRunWhileSlicesAreExposed(t *testing.T) {
	f := newExportsFile(oneExportTrie)
	f.exp = []trie.TrieExport{{Name: "_a", Address: 0x10}}
	f.setFunctions([]types.Function{{StartAddr: 0x10, EndAddr: 0x20}})
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Add(2)
		go func() {
			defer group.Done()
			requireSymbols(t, f, 0x10, "_a")
			if fn, err := f.GetFunctionForVMAddr(0x18); err != nil || fn.StartAddr != 0x10 {
				t.Errorf("function = %+v, %v", fn, err)
			}
		}()
		go func() {
			defer group.Done()
			exports, err := f.DyldExports()
			if funcs := f.GetFunctions(); err != nil || len(exports) != 1 || len(funcs) != 1 {
				t.Errorf("exports = %v, %v, functions = %v", exports, err, funcs)
			}
		}()
	}
	group.Wait()
}

func TestAddressLookupsRunConcurrently(t *testing.T) {
	f := newLookupBenchFile()
	var group sync.WaitGroup
	for i := uint64(0); i < 8; i++ {
		addr := 0x1000 + i*0x10
		group.Add(1)
		go func() {
			defer group.Done()
			if symbols, err := f.FindAddressSymbols(addr); err != nil || len(symbols) != 1 {
				t.Errorf("symbols at %#x = %v, %v", addr, symbols, err)
			}
			if fn, err := f.GetFunctionForVMAddr(addr); err != nil || fn.StartAddr != addr {
				t.Errorf("function at %#x = %+v, %v", addr, fn, err)
			}
		}()
	}
	group.Wait()
}

// The first lookups run while the functions are being indexed. The last function
// starts before the others, so a binary search would miss it.
func TestFunctionLookupsRunConcurrentlyWithUnorderedFunctions(t *testing.T) {
	f := newLookupBenchFile()
	f.setFunctions(append(f.functions, types.Function{StartAddr: 0x8, EndAddr: 0xc}))
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if fn, err := f.GetFunctionForVMAddr(0x9); err != nil || fn.StartAddr != 0x8 {
				t.Errorf("function at 0x9 = %+v, %v", fn, err)
			}
		}()
	}
	group.Wait()
}

// firstFunctionContaining is the lookup that GetFunctionForVMAddr must match.
func firstFunctionContaining(funcs []types.Function, addr uint64) (types.Function, bool) {
	for _, fn := range funcs {
		if addr >= fn.StartAddr && addr < fn.EndAddr {
			return fn, true
		}
	}
	return types.Function{}, false
}

func TestGetFunctionForVMAddr(t *testing.T) {
	for name, funcs := range map[string][]types.Function{
		"none":        nil,
		"contiguous":  {{StartAddr: 0x10, EndAddr: 0x20}, {StartAddr: 0x20, EndAddr: 0x30}},
		"gap":         {{StartAddr: 0x10, EndAddr: 0x14}, {StartAddr: 0x20, EndAddr: 0x30}},
		"empty first": {{StartAddr: 0x10, EndAddr: 0x10}, {StartAddr: 0x10, EndAddr: 0x20}},
		"no end":      {{StartAddr: 0x10, EndAddr: 0x20}, {StartAddr: 0x20}},
		"unsorted":    {{StartAddr: 0x20, EndAddr: 0x30}, {StartAddr: 0x10, EndAddr: 0x20}},
		"overlapping": {{StartAddr: 0x10, EndAddr: 0x30}, {StartAddr: 0x18, EndAddr: 0x20}},
	} {
		t.Run(name, func(t *testing.T) {
			f := &File{}
			f.setFunctions(funcs)
			for addr := uint64(0); addr < 0x40; addr++ {
				want, found := firstFunctionContaining(funcs, addr)
				got, err := f.GetFunctionForVMAddr(addr)
				if got != want || (err == nil) != found {
					t.Errorf("function at %#x = %+v, %v, want %+v", addr, got, err, want)
				}
			}
		})
	}
}

func TestGetFunctionForVMAddrWrappedStarts(t *testing.T) {
	// The second delta takes the third function back to 0x8.
	var deltas []byte
	for _, delta := range []uint64{0x10, 0x10, 1<<64 - 0x18, 0x4} {
		deltas = binary.AppendUvarint(deltas, delta)
	}
	f := newFunctionStartsFile(deltas)
	for addr, start := range map[uint64]uint64{0x8: 0x8, 0xb: 0x8, 0x10: 0x10, 0x1f: 0x10} {
		if fn, err := f.GetFunctionForVMAddr(addr); err != nil || fn.StartAddr != start {
			t.Errorf("function at %#x = %+v, %v, want start %#x", addr, fn, err, start)
		}
	}
	if fn, err := f.GetFunctionForVMAddr(0xc); err == nil {
		t.Errorf("function at 0xc = %+v", fn)
	}
}

const benchSymbolCount = 100_000

// newLookupBenchFile has functions of 0x10 bytes and a symbol for each of them,
// with the symbols out of address order.
func newLookupBenchFile() *File {
	f := &File{Symtab: &Symtab{}}
	var funcs []types.Function
	for i := uint64(0); i < benchSymbolCount; i++ {
		start := 0x1000 + i*0x10
		funcs = append(funcs, types.Function{StartAddr: start, EndAddr: start + 0x10})
		symbol := (i * 7919) % benchSymbolCount
		f.Symtab.Syms = append(f.Symtab.Syms,
			Symbol{Name: fmt.Sprintf("_sym%d", symbol), Value: 0x1000 + symbol*0x10})
	}
	f.setFunctions(funcs)
	return f
}

func BenchmarkFindAddressSymbols(b *testing.B) {
	f := newLookupBenchFile()
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if _, err := f.FindAddressSymbols(0x1000 + (uint64(n)*7919%benchSymbolCount)*0x10); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFindAddressSymbolsFirstCall(b *testing.B) {
	symtab := newLookupBenchFile().Symtab
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		f := &File{Symtab: symtab}
		if _, err := f.FindAddressSymbols(0x1000); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGetFunctionForVMAddr(b *testing.B) {
	f := newLookupBenchFile()
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if _, err := f.GetFunctionForVMAddr(0x1008 + (uint64(n)*7919%benchSymbolCount)*0x10); err != nil {
			b.Fatal(err)
		}
	}
}
