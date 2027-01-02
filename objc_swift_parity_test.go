package macho

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/blacktop/go-macho/pkg/fixupchains"
	"github.com/blacktop/go-macho/pkg/trie"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/objc"
	"github.com/blacktop/go-macho/types/swift"
)

func putLE(t *testing.T, dst []byte, vals ...any) {
	t.Helper()
	var buf bytes.Buffer
	for _, v := range vals {
		if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	copy(dst, buf.Bytes())
}

// encodeExportTrie builds a one-symbol trie whose terminal holds flags and values.
func encodeExportTrie(name string, flags types.ExportFlag, values ...uint64) []byte {
	terminal := binary.AppendUvarint(nil, uint64(flags))
	for _, v := range values {
		terminal = binary.AppendUvarint(terminal, v)
	}
	childOff := byte(len(name) + 4)
	out := append([]byte{0, 1}, name...)
	out = append(out, 0, childOff, byte(len(terminal)))
	out = append(out, terminal...)
	return append(out, 0)
}

func makeObjCParityFile(
	t *testing.T, data []byte, useChained bool, secs ...*types.Section,
) *File {
	t.Helper()
	f := &File{
		FileTOC: FileTOC{
			FileHeader: types.FileHeader{
				Magic: types.Magic64,
				Type:  types.MH_DYLIB,
				CPU:   types.CPUArm64,
			},
		},
	}
	f.AddSegment(&Segment{SegmentHeader: SegmentHeader{
		LoadCmd: types.LC_SEGMENT_64,
		Name:    "__TEXT",
		Addr:    0x1000,
		Memsz:   0x1000,
		Offset:  0,
		Filesz:  0x1000,
	}})
	f.AddSegment(&Segment{SegmentHeader: SegmentHeader{
		LoadCmd: types.LC_SEGMENT_64,
		Name:    "__DATA",
		Addr:    0x2000,
		Memsz:   0x1000,
		Offset:  0x1000,
		Filesz:  0x1000,
	}})
	for _, sec := range secs {
		f.AddSection(sec)
	}
	f.ByteOrder = binary.LittleEndian
	f.vma = &types.VMAddrConverter{
		Converter:    f.convertToVMAddr,
		VMAddr2Offet: f.getOffset,
		Offet2VMAddr: f.getVMAddress,
	}
	reader := types.NewCustomSectionReader(bytes.NewReader(data), f.vma, 0, int64(len(data)))
	f.sr = reader
	f.cr = reader
	if useChained {
		f.Loads = append(f.Loads, &DyldChainedFixups{})
	} else {
		f.Loads = append(f.Loads, &DyldInfoOnly{})
	}
	return f
}

// attachExportTrie puts the trie at 0x1d00 of the file, for LC_DYLD_EXPORTS_TRIE.
func attachExportTrie(f *File, data, trie []byte) {
	copy(data[0x1d00:], trie)
	f.Loads = append(f.Loads, &DyldExportsTrie{LinkEditData{LinkEditDataCmd: types.LinkEditDataCmd{
		LoadCmd: types.LC_DYLD_EXPORTS_TRIE, Offset: 0x1d00, Size: uint32(len(trie)),
	}}})
}

// attachDyldInfo gives f rebase opcodes, and bind opcodes for the slot at addr in
// __DATA. setDylib is the opcode that selects the library.
func attachDyldInfo(f *File, data []byte, addr uint64, setDylib byte, sym string, rebases ...byte) {
	binds := append([]byte{setDylib, types.BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM}, sym...)
	binds = append(binds, 0, types.BIND_OPCODE_SET_TYPE_IMM|types.BIND_TYPE_POINTER,
		types.BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB|1)
	binds = binary.AppendUvarint(binds, addr-0x2000)
	binds = append(binds, types.BIND_OPCODE_DO_BIND, types.BIND_OPCODE_DONE)
	copy(data[0x800:], binds)
	copy(data[0x900:], rebases)
	dinfo := f.DyldInfoOnly()
	dinfo.BindOff, dinfo.BindSize = 0x800, uint32(len(binds))
	dinfo.RebaseOff, dinfo.RebaseSize = 0x900, uint32(len(rebases))
}

func encodeChainedFixupsFormat(
	t *testing.T, format fixupchains.DCPtrKind, ordinal int, sym string,
) []byte {
	t.Helper()
	var buf bytes.Buffer
	const (
		startsOff  = uint32(28)
		importsOff = uint32(64)
		symbolsOff = uint32(68)
	)
	hdr := fixupchains.DyldChainedFixupsHeader{
		StartsOffset:  startsOff,
		ImportsOffset: importsOff,
		SymbolsOffset: symbolsOff,
		ImportsCount:  1,
		ImportsFormat: fixupchains.DC_IMPORT,
	}
	seg := fixupchains.DyldChainedStartsInSegment{
		Size:          24,
		PageSize:      0x1000,
		PointerFormat: format,
		SegmentOffset: 0x1000,
		PageCount:     1,
	}
	imp := fixupchains.DyldChainedImport(uint32(uint8(int8(ordinal))))
	for _, v := range []any{
		hdr,
		uint32(2), uint32(0), uint32(12), // DyldChainedStartsInImage
		seg, uint16(fixupchains.DYLD_CHAINED_PTR_START_NONE),
		imp,
	} {
		if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	buf.WriteString(sym)
	buf.WriteByte(0)
	return buf.Bytes()
}

func encodeChainedFixupsPayload(t *testing.T, ordinal int, sym string) []byte {
	return encodeChainedFixupsFormat(t, fixupchains.DYLD_CHAINED_PTR_64, ordinal, sym)
}

func makeChainedBind64(ordinal uint32) uint64 {
	return (uint64(1) << 63) | uint64(ordinal)
}

func writeSampleObjCClass(t *testing.T, data []byte) {
	t.Helper()
	// Class at 0x2400 -> RO at 0x2500 -> name "RealClass" at 0x1100,
	// 1 instance method "doWork" (0x1120) / "v16@0:8" (0x1130) at 0x2580.
	copy(data[0x100:], "RealClass\x00")
	copy(data[0x120:], "doWork\x00")
	copy(data[0x130:], "v16@0:8\x00")
	putLE(t, data[0x1400:], objc.ObjcClass64{DataVMAddrAndFastFlags: 0x2500})
	putLE(t, data[0x1500:], objc.ClassRO64{
		Flags:             objc.RO_ROOT,
		NameVMAddr:        0x1100,
		BaseMethodsVMAddr: 0x2580,
	})
	putLE(t, data[0x1580:],
		uint32(24), uint32(1), // method_list_t header (entsize=24, count=1)
		uint64(0x1120), uint64(0x1130), uint64(0x1200),
	)
}

func assertCategory(t *testing.T, cat objc.Category, wantName, wantClass string) {
	t.Helper()
	if cat.Name != wantName || cat.Class == nil || cat.Class.Name != wantClass {
		t.Fatalf("got (%q, %+v), want (%q, %q)", cat.Name, cat.Class, wantName, wantClass)
	}
}

func TestObjCCatlist2AndSwiftClassStub(t *testing.T) {
	data := make([]byte, 0x2000)
	writeSampleObjCClass(t, data)
	copy(data[0x160:], "CatOne\x00")
	copy(data[0x170:], "CatSwiftStub\x00")
	copy(data[0x180:], "CatExternal\x00")

	// Category 1 at 0x2600 (from __objc_catlist) on RealClass (0x2400).
	putLE(t, data[0x1600:], objc.CategoryT{NameVMAddr: 0x1160, ClsVMAddr: 0x2400})
	// Category 2 at 0x2640 (from __objc_catlist2) on Swift class stub at 0x2700 (isa=1).
	putLE(t, data[0x1640:], objc.CategoryT{NameVMAddr: 0x1170, ClsVMAddr: 0x2700})
	putLE(t, data[0x1700:], uint64(1), uint64(0x1300))
	// Category 3 at 0x2680 (from __objc_catlist2) on external bound class.
	putLE(t, data[0x1680:], objc.CategoryT{NameVMAddr: 0x1180})

	putLE(t, data[0x1000:], uint64(0x2600))
	putLE(t, data[0x1010:], uint64(0x2640), uint64(0x2680))

	f := makeObjCParityFile(t, data, true,
		&types.Section{SectionHeader: types.SectionHeader{
			Seg: "__DATA", Name: "__objc_catlist", Addr: 0x2000, Size: 8,
		}},
		&types.Section{SectionHeader: types.SectionHeader{
			Seg: "__DATA", Name: "__objc_catlist2", Addr: 0x2010, Size: 16,
		}},
	)
	attachBindSlot(t, f, data, bindSlotSpec{ // category 3's cls field
		addr: 0x2688, useChained: true, ordinal: 1, sym: "_OBJC_CLASS_$_ExtClass",
	})

	f.Symtab = &Symtab{Syms: []Symbol{
		{Name: "_$s4Demo4StubCMs", Type: types.N_SECT | types.N_EXT, Sect: 1, Value: 0x2700},
		{Name: "_OBJC_CLASS_$_Stub", Type: types.N_SECT | types.N_EXT, Sect: 1, Value: 0x2700},
	}}

	if toc := f.GetObjCToc(); toc.CatList != 3 {
		t.Fatalf("GetObjCToc().CatList = %d, want 3", toc.CatList)
	}
	cats, err := f.GetObjCCategories()
	if err != nil || len(cats) != 3 {
		t.Fatalf("GetObjCCategories() len=%d err=%v", len(cats), err)
	}
	assertCategory(t, cats[0], "CatOne", "RealClass")
	assertCategory(t, cats[1], "CatSwiftStub", "Stub")
	assertCategory(t, cats[2], "CatExternal", "ExtClass")
	if !cats[1].Class.IsSwift() || cats[1].Class.ClassPtr != 0x2700 {
		t.Fatalf("cat[1] class = (swift=%v, ptr=%#x)",
			cats[1].Class.IsSwift(), cats[1].Class.ClassPtr)
	}
}

type bindSlotSpec struct {
	addr       uint64
	useChained bool
	ordinal    int
	sym        string
}

func attachBindSlot(t *testing.T, f *File, data []byte, spec bindSlotSpec) {
	t.Helper()
	if spec.useChained {
		putLE(t, data[spec.addr-0x1000:], makeChainedBind64(0))
		payload := encodeChainedFixupsPayload(t, spec.ordinal, spec.sym)
		copy(data[0x1c00:], payload)
		for _, l := range f.Loads {
			if dcfLC, ok := l.(*DyldChainedFixups); ok {
				dcfLC.Offset = 0x1c00
				dcfLC.Size = uint32(len(payload))
			}
		}
		return
	}
	setBinds(f, types.Bind{
		Name: spec.sym, Dylib: f.LibraryOrdinalName(spec.ordinal), Start: spec.addr,
	})
}

func TestObjCSelfAndFlatBoundClassesResolveFullBody(t *testing.T) {
	const classSym = "_OBJC_CLASS_$_RealClass"
	exportTrie := encodeExportTrie(classSym, 0, 0x2400-0x1000)

	cases := []struct {
		name       string
		useChained bool
		ordinal    int
		local      bool // the bind names the class that this image defines
	}{
		{"chained_self_export_trie", true, types.BIND_SPECIAL_DYLIB_SELF, true},
		{"chained_flat_local", true, types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP, true},
		{"chained_flat_ext", true, types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP, false},
		{"chained_external", true, 1, false},
		{"dyldinfo_self_export_trie", false, types.BIND_SPECIAL_DYLIB_SELF, true},
		{"dyldinfo_flat_local", false, types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP, true},
		{"dyldinfo_external", false, 1, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			writeSampleObjCClass(t, data)
			f := makeObjCParityFile(t, data, tc.useChained,
				&types.Section{SectionHeader: types.SectionHeader{
					Seg: "__DATA", Name: "__objc_classlist", Addr: 0x2000, Size: 8,
				}},
			)
			symName, wantName := "_OBJC_CLASS_$_ExtOnly", "ExtOnly"
			if tc.local {
				symName, wantName = classSym, "RealClass"
				attachExportTrie(f, data, exportTrie)
				f.Symtab = &Symtab{Syms: []Symbol{{Name: classSym, Type: 0x01, Sect: 0, Value: 0}}}
			}
			attachBindSlot(t, f, data, bindSlotSpec{
				addr: 0x2000, useChained: tc.useChained, ordinal: tc.ordinal, sym: symName,
			})
			assertResolvedClass(t, f, wantName, tc.local)
		})
	}
}

func assertResolvedClass(t *testing.T, f *File, wantName string, wantMethod bool) {
	t.Helper()
	classes, err := f.GetObjCClasses()
	if err != nil {
		t.Fatalf("GetObjCClasses() error = %v", err)
	}
	if len(classes) != 1 || classes[0].Name != wantName {
		t.Fatalf("classes = %+v, want single %q", classes, wantName)
	}
	hasMethod := len(classes[0].InstanceMethods) == 1 &&
		classes[0].InstanceMethods[0].Name == "doWork"
	if hasMethod != wantMethod {
		t.Fatalf("hasMethod = %v, want %v (methods=%+v)",
			hasMethod, wantMethod, classes[0].InstanceMethods)
	}
}

func TestObjCClassAndSuperReferencesResolveBinds(t *testing.T) {
	cases := []struct {
		name       string
		secName    string
		useChained bool
		bindSym    string
		wantName   string
	}{
		{"classrefs_chained", "__objc_classrefs", true, "_OBJC_CLASS_$_ExtClass", "ExtClass"},
		{"superrefs_chained", "__objc_superrefs", true, "_OBJC_METACLASS_$_ExtMeta", "ExtMeta"},
		{"classrefs_dyldinfo", "__objc_classrefs", false, "_OBJC_CLASS_$_ExtClass", "ExtClass"},
		{"superrefs_dyldinfo", "__objc_superrefs", false, "_OBJC_METACLASS_$_ExtMeta", "ExtMeta"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			f := makeObjCParityFile(t, data, tc.useChained,
				&types.Section{SectionHeader: types.SectionHeader{
					Seg: "__DATA", Name: tc.secName, Addr: 0x2000, Size: 8,
				}},
			)
			attachBindSlot(t, f, data, bindSlotSpec{
				addr: 0x2000, useChained: tc.useChained, ordinal: 1, sym: tc.bindSym,
			})
			var refs map[uint64]*objc.Class
			var err error
			if tc.secName == "__objc_classrefs" {
				refs, err = f.GetObjCClassReferences()
			} else {
				refs, err = f.GetObjCSuperReferences()
			}
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if cls := refs[0x2000]; cls == nil || cls.Name != tc.wantName {
				t.Fatalf("refs[0x2000] = %+v, want %q", cls, tc.wantName)
			}
		})
	}
}

func writeSwiftStructDescriptor(t *testing.T, data []byte) {
	t.Helper()
	// Module context descriptor at 0x1300 -> name "DemoMod" at 0x1320.
	copy(data[0x320:], "DemoMod\x00")
	putLE(t, data[0x300:],
		uint32(swift.CDKindModule),
		int32(0),
		int32(0x1320-0x1308),
	)
	// Struct context descriptor at 0x1400 -> parent 0x1300, name "MyType" at 0x1420.
	copy(data[0x420:], "MyType\x00")
	putLE(t, data[0x400:],
		uint32(swift.CDKindStruct),
		int32(0x1300-0x1404),
		int32(0x1420-0x1408),
	)
}

func TestSwiftIndirectTypeDescriptorBindOrigins(t *testing.T) {
	const typeSym = "_$s7DemoMod6MyTypeVMn"
	exportTrie := encodeExportTrie(typeSym, 0, 0x1400-0x1000)

	type swiftDescExpect struct {
		name   string
		parent string
		addr   uint64
	}
	cases := []struct {
		name       string
		useChained bool
		ordinal    int
		sym        string
		want       swiftDescExpect
	}{
		{"chained_self", true, types.BIND_SPECIAL_DYLIB_SELF, typeSym,
			swiftDescExpect{"MyType", "DemoMod", 0x1400}},
		{"dyldinfo_self", false, types.BIND_SPECIAL_DYLIB_SELF, typeSym,
			swiftDescExpect{"MyType", "DemoMod", 0x1400}},
		{"chained_flat", true, types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP, typeSym,
			swiftDescExpect{typeSym, "", makeChainedBind64(0)}},
		{"chained_ext", true, 1, "_$s3Ext4TypeVMn",
			swiftDescExpect{"_$s3Ext4TypeVMn", "", makeChainedBind64(0)}},
		{"dyldinfo_ext", false, 1, "_$s3Ext4TypeVMn",
			swiftDescExpect{"_$s3Ext4TypeVMn", "", 0x2080}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			writeSwiftStructDescriptor(t, data)
			f := makeObjCParityFile(t, data, tc.useChained)
			attachExportTrie(f, data, exportTrie)
			attachBindSlot(t, f, data, bindSlotSpec{
				addr: 0x2080, useChained: tc.useChained, ordinal: tc.ordinal, sym: tc.sym,
			})
			got, err := f.readIndirectTypeDescriptor(0x2080)
			if err != nil {
				t.Fatalf("readIndirectTypeDescriptor() error = %v", err)
			}
			if got.Name != tc.want.name || got.Address != tc.want.addr {
				t.Fatalf("got (%q, %#x), want (%q, %#x)",
					got.Name, got.Address, tc.want.name, tc.want.addr)
			}
			gotParent := ""
			if got.Parent != nil {
				gotParent = got.Parent.Name
			}
			if gotParent != tc.want.parent {
				t.Fatalf("parent = %q, want %q", gotParent, tc.want.parent)
			}
		})
	}
}

func TestObjCCatlist2OffsetFormatEndOfSegmentStub(t *testing.T) {
	const (
		base     = uint64(0x100000000)
		dataAddr = base + 0x1000
		stubAddr = dataAddr + 0xff0 // final 16 bytes of __DATA
	)
	for _, tc := range []struct {
		name   string
		format fixupchains.DCPtrKind
	}{
		{"ptr64_offset", fixupchains.DYLD_CHAINED_PTR_64_OFFSET},
		{"arm64e_userland24", fixupchains.DYLD_CHAINED_PTR_ARM64E_USERLAND24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			copy(data[0x100:], "RealClass\x00")
			copy(data[0x120:], "CatBefore\x00")
			copy(data[0x130:], "CatStub\x00")
			putLE(t, data[0x1400:], objc.ObjcClass64{DataVMAddrAndFastFlags: 0x1500})
			putLE(t, data[0x1500:], objc.ClassRO64{Flags: objc.RO_ROOT, NameVMAddr: 0x100})
			putLE(t, data[0x1600:], objc.CategoryT{NameVMAddr: 0x120, ClsVMAddr: 0x1400})
			putLE(t, data[0x1640:], objc.CategoryT{NameVMAddr: 0x130, ClsVMAddr: 0x1ff0})
			putLE(t, data[0x1ff0:], uint64(1), uint64(0x200)) // 16B stub at end of __DATA
			putLE(t, data[0x1000:], uint64(0x1600))
			putLE(t, data[0x1010:], uint64(0x1640))

			payload := encodeChainedFixupsFormat(t, tc.format, 1, "_OBJC_CLASS_$_Ext")
			copy(data[0x1c00:], payload)
			f := makeObjCParityFile(t, data, true,
				&types.Section{SectionHeader: types.SectionHeader{
					Seg: "__DATA", Name: "__objc_catlist", Addr: dataAddr, Size: 8,
				}},
				&types.Section{SectionHeader: types.SectionHeader{
					Seg: "__DATA", Name: "__objc_catlist2", Addr: dataAddr + 0x10, Size: 8,
				}},
			)
			f.Type = types.MH_EXECUTE
			f.Segment("__TEXT").Addr, f.Segment("__DATA").Addr = base, dataAddr
			for _, l := range f.Loads {
				if cmd, ok := l.(*DyldChainedFixups); ok {
					cmd.Offset, cmd.Size = 0x1c00, uint32(len(payload))
				}
			}
			cats, err := f.GetObjCCategories()
			if err != nil || len(cats) != 2 {
				t.Fatalf("GetObjCCategories() len=%d err=%v", len(cats), err)
			}
			assertCategory(t, cats[0], "CatBefore", "RealClass")
			if cats[1].Name != "CatStub" || !cats[1].Class.IsSwift() ||
				cats[1].Class.ClassPtr != stubAddr {
				t.Fatalf("cat[1] = (%q, swift=%v, ptr=%#x)",
					cats[1].Name, cats[1].Class.IsSwift(), cats[1].Class.ClassPtr)
			}
		})
	}
}

func runConcurrent(workers int, fn func()) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			<-start
			fn()
		}()
	}
	close(start)
	wg.Wait()
}

func TestConcurrentExportLookupAndReset(t *testing.T) {
	const sym = "_OBJC_CLASS_$_RealClass"
	trieA := encodeExportTrie(sym, 0, 0x2400-0x1000)
	trieB := encodeExportTrie(sym, 0, 0x2600-0x1000)

	for _, tc := range []struct {
		name       string
		useChained bool
	}{{"chained", true}, {"dyldinfo", false}} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			f := makeObjCParityFile(t, data, tc.useChained)
			if tc.useChained {
				attachExportTrie(f, data, trieA)
				attachBindSlot(t, f, data, bindSlotSpec{
					addr: 0x2000, useChained: true, ordinal: types.BIND_SPECIAL_DYLIB_SELF, sym: sym,
				})
			} else {
				attachDyldInfo(f, data, 0x2000, types.BIND_OPCODE_SET_DYLIB_ORDINAL_IMM, sym)
				copy(data[0x1d00:], trieA)
				f.DyldInfoOnly().ExportOff, f.DyldInfoOnly().ExportSize = 0x1d00, uint32(len(trieA))
			}
			resolve := func(want uint64) {
				if got := f.resolveSlotPointer(f.fixupState(), 0x2000, makeChainedBind64(0)); got != want {
					t.Errorf("resolveSlotPointer() = %#x, want %#x", got, want)
				}
			}
			runConcurrent(8, func() {
				for i := 0; i < 20; i++ {
					_, _ = f.FindSymbolAddress("_NotAnExport")
					resolve(0x2400)
					f.ResetFixupsCache()
				}
			})
			resolve(0x2400)
			copy(data[0x1d00:], trieB)
			resolve(0x2400) // cached
			f.ResetFixupsCache()
			resolve(0x2600)
		})
	}
}

func assertDyldInfoSlot(t *testing.T, f *File, slot uint64, wantName string, want uint64) {
	t.Helper()
	if name, err := f.GetBindName(slot); err != nil || name != wantName {
		t.Errorf("GetBindName() = (%q, %v), want %q", name, err, wantName)
	}
	if got, err := f.GetSlidPointerAtAddress(slot); err != nil || got != want {
		t.Errorf("GetSlidPointerAtAddress() = (%#x, %v), want %#x", got, err, want)
	}
	if binds, err := f.GetBindInfo(); err != nil || len(binds) != 1 {
		t.Errorf("GetBindInfo() = (%+v, %v), want one bind", binds, err)
	}
}

// The slot at 0x2008 has a rebase to 0x2300 and a bind to an export at 0x2400.
func TestConcurrentDyldInfoLookupsAndReset(t *testing.T) {
	const sym = "_target"
	for _, tc := range []struct {
		name    string
		rebases []byte
		want    uint64
		wantErr bool
	}{
		{"valid", []byte{
			types.REBASE_OPCODE_SET_TYPE_IMM | types.REBASE_TYPE_POINTER,
			types.REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 1, 8,
			types.REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1, types.REBASE_OPCODE_DONE,
		}, 0x2300, false},
		{"malformed", []byte{0xf0}, 0x2400, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			putLE(t, data[0x1008:], uint64(0x2300))
			f := makeObjCParityFile(t, data, false)
			attachDyldInfo(f, data, 0x2008, types.BIND_OPCODE_SET_DYLIB_ORDINAL_IMM, sym, tc.rebases...)
			attachExportTrie(f, data, encodeExportTrie(sym, 0, 0x1400))
			runConcurrent(8, func() {
				for i := 0; i < 20; i++ {
					if _, err := f.GetRebaseInfo(); (err != nil) != tc.wantErr {
						t.Errorf("GetRebaseInfo() error = %v, want error %v", err, tc.wantErr)
					}
					assertDyldInfoSlot(t, f, 0x2008, sym, tc.want)
					f.ResetFixupsCache()
				}
			})
		})
	}
}

func TestSwiftIndirectTypeDescriptorCustomConverter(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target uint64
		want   string
	}{
		{"in_image", 0x1400, "MyType"},
		{"outside_image", 0x900000, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			writeSwiftStructDescriptor(t, data)
			// Protocol descriptor at 0x1500 -> name "HasLabel" at 0x1520.
			copy(data[0x520:], "HasLabel\x00")
			putLE(t, data[0x500:], uint32(swift.CDKindProtocol), int32(0), int32(0x1520-0x1508))
			// Conformance descriptor at 0x1600 in __TEXT.__swift5_proto:
			//   ProtocolOffsest -> 0x1500, TypeRefOffsest -> GOT slot 0x2080 (IndirectTypeDescriptor).
			putLE(t, data[0x600:],
				int32(0x1500-0x1600),
				int32(0x2080-0x1604),
				int32(0),
				uint32(swift.IndirectTypeDescriptor)<<3,
			)
			putLE(t, data[0x640:], int32(0x1600-0x1640)) // __swift5_proto entry

			f := makeObjCParityFile(t, data, true)
			f.Loads[0].(*Segment).Nsect = 1
			f.Sections = append(f.Sections, &types.Section{SectionHeader: types.SectionHeader{
				Seg: "__TEXT", Name: "__swift5_proto", Addr: 0x1640, Offset: 0x640, Size: 4,
			}})
			extRaw := makeChainedBind64(0)
			attachBindSlot(t, f, data, bindSlotSpec{
				addr: 0x2080, useChained: true, ordinal: 1, sym: "_$sSSMn",
			})
			conversions := 0
			f.customPointerConverter = true
			f.vma.Converter = func(v uint64) uint64 {
				if v == extRaw {
					conversions++
					return tc.target
				}
				return v
			}
			confs, err := f.GetSwiftProtocolConformances()
			if err != nil || len(confs) != 1 {
				t.Fatalf("GetSwiftProtocolConformances() len=%d err=%v", len(confs), err)
			}
			got := confs[0].TypeRef
			if conversions != 1 || got.Name != tc.want || got.Address != tc.target {
				t.Fatalf("conversions=%d typeref=%+v, want 1 / %q@%#x",
					conversions, got, tc.want, tc.target)
			}
		})
	}
}

func TestFindSymbolAddressAbsoluteSymbol(t *testing.T) {
	f := makeObjCParityFile(t, make([]byte, 0x2000), false)
	f.Symtab = &Symtab{Syms: []Symbol{
		{Name: "_UndefSym", Type: types.N_UNDF | types.N_EXT, Sect: 0, Value: 0},
		{Name: "_DemoAbsolute", Type: types.N_ABS | types.N_EXT, Sect: 0, Value: 0x42},
	}}
	got, err := f.FindSymbolAddress("_DemoAbsolute")
	if err != nil || got != 0x42 {
		t.Fatalf("FindSymbolAddress(_DemoAbsolute) = (%#x, %v), want (0x42, nil)", got, err)
	}
	if _, err := f.FindSymbolAddress("_UndefSym"); err == nil {
		t.Fatal("FindSymbolAddress(_UndefSym) succeeded, want error")
	}
}

func makeObjC32BitReferenceFile(t *testing.T) *File {
	t.Helper()
	data := make([]byte, 0x2000)
	copy(data[0x100:], "selA\x00selB\x00")
	putLE(t, data[0x1010:], uint32(0x1100), uint32(0x1105), uint32(0x2200), uint32(0x2300))
	putLE(t, data[0x1200:], objc.ProtocolT{NameVMAddr: 0x1100, Size: 72})
	putLE(t, data[0x1300:], objc.ProtocolT{NameVMAddr: 0x1105, Size: 72})
	slots := func(name string, addr uint64) *types.Section { // two 4-byte slots
		return &types.Section{SectionHeader: types.SectionHeader{
			Seg: "__DATA", Name: name, Addr: addr, Size: 8,
		}}
	}
	f := makeObjCParityFile(t, data, false, slots("__objc_classrefs", 0x2000),
		slots("__objc_superrefs", 0x2008), slots("__objc_selrefs", 0x2010),
		slots("__objc_protorefs", 0x2018))
	f.Magic, f.CPU = types.Magic32, types.CPUArm
	for _, seg := range f.Segments() {
		seg.LoadCmd = types.LC_SEGMENT
	}
	setBinds(f,
		types.Bind{Start: 0x2000, Name: "_OBJC_CLASS_$_First", Dylib: "Foundation"},
		types.Bind{Start: 0x2004, Name: "_OBJC_CLASS_$_Second", Dylib: "Foundation"},
		types.Bind{Start: 0x2008, Name: "_OBJC_METACLASS_$_MetaA", Dylib: "Foundation"},
		types.Bind{Start: 0x200c, Name: "_OBJC_CLASS_$_SuperB", Dylib: "Foundation"},
	)
	return f
}

func assertRefNames[T any](
	t *testing.T, get func() (map[uint64]*T, error), name func(*T) string, want map[uint64]string,
) {
	t.Helper()
	refs, err := get()
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[uint64]string)
	for slot, ref := range refs {
		got[slot] = name(ref)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("references = %v, want %v", got, want)
	}
}

func TestObjC32BitExternalReferences(t *testing.T) {
	f := makeObjC32BitReferenceFile(t)
	class := func(c *objc.Class) string { return c.Name }
	assertRefNames(t, f.GetObjCClassReferences, class,
		map[uint64]string{0x2000: "First", 0x2004: "Second"})
	assertRefNames(t, f.GetObjCSuperReferences, class,
		map[uint64]string{0x2008: "MetaA", 0x200c: "SuperB"})
	assertRefNames(t, f.GetObjCSelectorReferences, func(s *objc.Selector) string { return s.Name },
		map[uint64]string{0x2010: "selA", 0x2014: "selB"})
	assertRefNames(t, f.GetObjCProtoReferences, func(p *objc.Protocol) string { return p.Name },
		map[uint64]string{0x2018: "selA", 0x201c: "selB"})
}

func TestResolveBindTargetLocalDefinitions(t *testing.T) {
	const (
		name   = "_target"
		addend = 8
		raw    = uint64(0xfeed)
		self   = types.BIND_SPECIAL_DYLIB_SELF
		flat   = types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP

		absolute = types.EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE
		tls      = types.EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL
		resolver = types.EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER
		reexport = types.EXPORT_SYMBOL_FLAGS_REEXPORT
		unknown  = types.EXPORT_SYMBOL_FLAGS_KIND_MASK
	)
	sect := func(typ types.NType) *Symbol {
		return &Symbol{Name: name, Type: types.N_SECT | typ, Sect: 1, Value: 0x1400}
	}
	defs := func(start, count uint32) *types.DysymtabCmd {
		return &types.DysymtabCmd{Iextdefsym: start, Nextdefsym: count}
	}
	export := func(flags types.ExportFlag, values ...uint64) []byte {
		return encodeExportTrie(name, flags, values...)
	}
	for _, tc := range []struct {
		name       string
		sym        *Symbol
		dysymtab   *types.DysymtabCmd
		trie       []byte
		self, flat uint64
	}{
		{"static", sect(0), nil, nil, 0x1408, raw},
		{"private_extern", sect(types.N_EXT | types.N_PEXT), nil, nil, 0x1408, raw},
		{"external", sect(types.N_EXT), nil, nil, 0x1408, 0x1408},
		{"external_in_dysymtab", sect(types.N_EXT), defs(0, 1), nil, 0x1408, 0x1408},
		{"external_not_in_dysymtab", sect(types.N_EXT), defs(1, 0), nil, 0x1408, raw},
		{"bad_dysymtab", sect(types.N_EXT), defs(0, 2), nil, 0x1408, raw},
		{"external_not_in_trie", sect(types.N_EXT), nil, encodeExportTrie("_other", 0, 0x500),
			0x1408, raw},
		{"undefined", &Symbol{Name: name, Type: types.N_EXT}, nil, nil, 0, raw},
		{"absolute", &Symbol{Name: name, Type: types.N_ABS, Value: 0x42}, nil, nil, 0x4a, raw},
		{"export", nil, nil, export(0, 0x400), 0x1408, 0x1408},
		{"export_absolute", nil, nil, export(absolute, 0x42), 0x4a, 0x4a},
		{"export_absolute_zero", nil, nil, export(absolute, 0), 8, 8},
		{"export_thread_local", nil, nil, export(tls, 0x400), 0x1408, 0x1408},
		{"export_resolver", nil, nil, export(resolver, 0x500, 0x400), 0x1508, 0x1508}, // the stub
		{"export_reexport", nil, nil, export(reexport, 1, 0), 0, raw},
		{"export_unknown_kind", nil, nil, export(unknown, 0x55), 0, raw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			f := makeObjCParityFile(t, data, false)
			if tc.sym != nil {
				f.Symtab = &Symtab{Syms: []Symbol{*tc.sym}}
			}
			if tc.dysymtab != nil {
				f.Dysymtab = &Dysymtab{DysymtabCmd: *tc.dysymtab}
			}
			if tc.trie != nil {
				attachExportTrie(f, data, tc.trie)
			}
			for ordinal, want := range map[int]uint64{self: tc.self, flat: tc.flat} {
				if got := f.resolveBindTarget(f.fixupState(), ordinal, name, addend, raw); got != want {
					t.Errorf("resolveBindTarget(%d) = %#x, want %#x", ordinal, got, want)
				}
			}
		})
	}
}

func TestObjCCategoryBindSurvivesBadRebaseInfo(t *testing.T) {
	data := make([]byte, 0x2000)
	copy(data[0x100:], "MyCat\x00")
	putLE(t, data[0x1000:], uint64(0x2100))
	putLE(t, data[0x1100:], objc.CategoryT{NameVMAddr: 0x1100})
	f := makeObjCParityFile(t, data, false, &types.Section{SectionHeader: types.SectionHeader{
		Seg: "__DATA", Name: "__objc_catlist", Addr: 0x2000, Size: 8,
	}})
	attachDyldInfo(f, data, 0x2108, // category_t.cls
		types.BIND_OPCODE_SET_DYLIB_ORDINAL_IMM|1, "_OBJC_CLASS_$_Ext", 0xf0) // not a rebase opcode

	_, first := f.GetRebaseInfo()
	if _, err := f.GetRebaseInfo(); err == nil || err != first {
		t.Fatalf("GetRebaseInfo() errors = %v, then %v, want the same error", first, err)
	}
	cats, err := f.GetObjCCategories()
	if err != nil || len(cats) != 1 {
		t.Fatalf("GetObjCCategories() len=%d err=%v", len(cats), err)
	}
	assertCategory(t, cats[0], "MyCat", "Ext")

	data[0x900] = types.REBASE_OPCODE_DONE
	f.ResetFixupsCache()
	if _, err := f.GetRebaseInfo(); err != nil {
		t.Fatalf("GetRebaseInfo() after a reset: %v", err)
	}
}

func TestObjCBoundMetaclassKeepsClassMethods(t *testing.T) {
	const metaSym = "_OBJC_METACLASS_$_RealClass"
	for _, tc := range []struct {
		name        string
		ordinal     int
		wantMethods int
		wantIsa     uint64
	}{
		{"self", types.BIND_SPECIAL_DYLIB_SELF, 1, 0x2800},
		{"flat", types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP, 1, 0x2800},
		{"external", 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			writeSampleObjCClass(t, data)
			putLE(t, data[0x1000:], uint64(0x2400))
			putLE(t, data[0x1500:], uint32(0)) // not a root class
			// Metaclass at 0x2800 -> RO at 0x2900 -> the method list of the class.
			putLE(t, data[0x1800:], objc.ObjcClass64{DataVMAddrAndFastFlags: 0x2900})
			putLE(t, data[0x1900:], objc.ClassRO64{
				Flags: objc.RO_META, NameVMAddr: 0x1100, BaseMethodsVMAddr: 0x2580,
			})
			f := makeObjCParityFile(t, data, false, &types.Section{SectionHeader: types.SectionHeader{
				Seg: "__DATA", Name: "__objc_classlist", Addr: 0x2000, Size: 8,
			}})
			attachExportTrie(f, data, encodeExportTrie(metaSym, 0, 0x1800))
			attachBindSlot(t, f, data, bindSlotSpec{addr: 0x2400, ordinal: tc.ordinal, sym: metaSym})
			classes, err := f.GetObjCClasses()
			if err != nil || len(classes) != 1 {
				t.Fatalf("GetObjCClasses() len=%d err=%v", len(classes), err)
			}
			c := classes[0]
			if len(c.ClassMethods) != tc.wantMethods || c.Isa != "RealClass" ||
				c.IsaVMAddr != tc.wantIsa {
				t.Fatalf("class methods=%d isa=%q@%#x, want %d RealClass@%#x",
					len(c.ClassMethods), c.Isa, c.IsaVMAddr, tc.wantMethods, tc.wantIsa)
			}
		})
	}
}

// The image maps address 0, where there can be a class or a class stub.
func TestObjCNullClassPointerUsesBind(t *testing.T) {
	noFixups := func(f *File, _ []byte) { f.Loads = f.Loads[:len(f.Loads)-1] }
	for _, tc := range []struct {
		name   string
		change func(f *File, data []byte)
		want   string
	}{
		{"class_at_zero", func(*File, []byte) {}, "External"},
		{"cached_at_zero", func(f *File, _ []byte) {
			f.objcReader().PutObjC(0, &objc.Class{Name: "Cached"})
		}, "External"},
		{"stub_at_zero", func(_ *File, data []byte) { data[0] = 1 }, "External"},
		{"no_fixups", noFixups, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			putLE(t, data, objc.ObjcClass64{DataVMAddrAndFastFlags: 0x900})
			putLE(t, data[0x900:], objc.ClassRO64{Flags: objc.RO_ROOT, NameVMAddr: 0xa00})
			copy(data[0xa00:], "Phantom\x00Cat\x00")
			putLE(t, data[0x1000:], uint64(0x1500))
			putLE(t, data[0x1500:], objc.CategoryT{NameVMAddr: 0xa08})
			f := makeObjCParityFile(t, data, false,
				&types.Section{SectionHeader: types.SectionHeader{
					Seg: "__DATA", Name: "__objc_catlist", Addr: 0x1000, Size: 8,
				}},
				&types.Section{SectionHeader: types.SectionHeader{
					Seg: "__DATA", Name: "__objc_classrefs", Addr: 0x1010, Size: 8,
				}})
			f.Segment("__TEXT").Addr, f.Segment("__DATA").Addr = 0, 0x1000
			setBinds(f, types.Bind{Start: 0x1508, Name: "_OBJC_CLASS_$_External"},
				types.Bind{Start: 0x1010, Name: "_OBJC_CLASS_$_External"})
			tc.change(f, data)

			cats, err := f.GetObjCCategories()
			if err != nil || len(cats) != 1 {
				t.Fatalf("GetObjCCategories() len=%d err=%v", len(cats), err)
			}
			assertCategory(t, cats[0], "Cat", tc.want)
			if cats[0].Class.IsSwift() {
				t.Error("null class pointer was read as a Swift class stub")
			}
			refs := map[uint64]string{}
			if tc.want != "" {
				refs[0x1010] = tc.want
			}
			assertRefNames(t, f.GetObjCClassReferences,
				func(c *objc.Class) string { return c.Name }, refs)
		})
	}
}

func TestObjCCategoryConvertsClassPointerOnce(t *testing.T) {
	data := make([]byte, 0x2000)
	writeSampleObjCClass(t, data)
	copy(data[0x160:], "Cat\x00")
	putLE(t, data[0x1000:], uint64(0x2600))
	putLE(t, data[0x1600:], objc.CategoryT{NameVMAddr: 0x1160, ClsVMAddr: 0xb00})
	f := makeObjCParityFile(t, data, false, &types.Section{SectionHeader: types.SectionHeader{
		Seg: "__DATA", Name: "__objc_catlist", Addr: 0x2000, Size: 8,
	}})
	conversions := 0
	f.customPointerConverter = true
	f.vma.Converter = func(v uint64) uint64 {
		if v == 0xb00 {
			conversions++
			return 0x2400
		}
		return v
	}
	cats, err := f.GetObjCCategories()
	if err != nil || len(cats) != 1 {
		t.Fatalf("GetObjCCategories() len=%d err=%v", len(cats), err)
	}
	assertCategory(t, cats[0], "Cat", "RealClass")
	if conversions != 1 {
		t.Fatalf("class pointer was converted %d times, want once", conversions)
	}
}

// makeStubCategoryFile has a category on a Swift class stub at 0x2300, which no
// Swift metadata describes.
func makeStubCategoryFile(t *testing.T, data []byte) *File {
	t.Helper()
	copy(data[0x100:], "Cat\x00")
	putLE(t, data[0x1000:], uint64(0x2100))
	putLE(t, data[0x1100:], objc.CategoryT{NameVMAddr: 0x1100, ClsVMAddr: 0x2300})
	putLE(t, data[0x1300:], uint64(1))
	return makeObjCParityFile(t, data, false, &types.Section{SectionHeader: types.SectionHeader{
		Seg: "__DATA", Name: "__objc_catlist", Addr: 0x2000, Size: 8,
	}})
}

func TestObjCStubNameSources(t *testing.T) {
	const sym = "_OBJC_CLASS_$_Owner"
	trie := encodeExportTrie(sym, 0, 0x1300)
	truncated := []byte{5}
	nlist := func(f *File) {
		f.Symtab = &Symtab{Syms: []Symbol{{Name: sym, Type: types.N_SECT, Sect: 1, Value: 0x2300}}}
	}
	badBinds := func(f *File, data []byte) {
		attachDyldInfo(f, data, 0x2000, 0xf0, sym) // not a bind opcode
	}
	for _, tc := range []struct {
		name    string
		change  func(f *File, data []byte)
		want    string
		wantErr bool
	}{
		{"none", func(*File, []byte) {}, "", false},
		{"trie", func(f *File, data []byte) { attachExportTrie(f, data, trie) }, "Owner", false},
		{"dyld_info_trie", func(f *File, data []byte) {
			copy(data[0x1d00:], trie)
			f.DyldInfoOnly().ExportOff, f.DyldInfoOnly().ExportSize = 0x1d00, uint32(len(trie))
		}, "Owner", false},
		{"bad_trie", func(f *File, data []byte) { attachExportTrie(f, data, truncated) }, "", true},
		{"bad_trie_and_nlist", func(f *File, data []byte) {
			attachExportTrie(f, data, truncated)
			nlist(f)
		}, "Owner", false},
		{"bad_binds", badBinds, "", true},
		{"bad_binds_and_nlist", func(f *File, data []byte) { badBinds(f, data); nlist(f) },
			"Owner", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			f := makeStubCategoryFile(t, data)
			tc.change(f, data)
			cats, err := f.GetObjCCategories()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("GetObjCCategories() = %+v, want an error", cats)
				}
				return
			}
			if err != nil || len(cats) != 1 {
				t.Fatalf("GetObjCCategories() len=%d err=%v", len(cats), err)
			}
			assertCategory(t, cats[0], "Cat", tc.want)
		})
	}
}

func TestConcurrentColdExports(t *testing.T) {
	const sym = "_OBJC_CLASS_$_Owner"
	for round := 0; round < 20; round++ {
		data := make([]byte, 0x2000)
		f := makeStubCategoryFile(t, data)
		attachExportTrie(f, data, encodeExportTrie(sym, 0, 0x1300))
		var (
			exports         []trie.TrieExport
			cats            []objc.Category
			expErr, catsErr error
			worker          atomic.Int32
		)
		calls := []func(){ // one of each, because the ObjC reader seeks in a shared reader
			func() { exports, expErr = f.DyldExports() },
			func() { cats, catsErr = f.GetObjCCategories() },
			func() {
				f.resolveFunctionVariantSymbolsIfParsed(&FunctionVariants{
					Data: &types.FuncVarData{Tables: make([]types.FuncVarTable, 1)},
				})
			},
		}
		runConcurrent(len(calls), func() { calls[worker.Add(1)-1]() })
		if expErr != nil || len(exports) != 1 || exports[0].Name != sym {
			t.Fatalf("DyldExports() = %+v, %v", exports, expErr)
		}
		if catsErr != nil || len(cats) != 1 {
			t.Fatalf("GetObjCCategories() len=%d err=%v", len(cats), catsErr)
		}
		assertCategory(t, cats[0], "Cat", "Owner")
	}
}

func TestObjCStubNameAfterReset(t *testing.T) {
	data := make([]byte, 0x2000)
	f := makeStubCategoryFile(t, data)
	attachExportTrie(f, data, encodeExportTrie("_OBJC_CLASS_$_First", 0, 0x1300))
	for _, name := range []string{"First", "Other"} {
		copy(data[0x1d00:], encodeExportTrie("_OBJC_CLASS_$_"+name, 0, 0x1300))
		f.ResetFixupsCache()
		cats, err := f.GetObjCCategories()
		if err != nil || len(cats) != 1 {
			t.Fatalf("GetObjCCategories() len=%d err=%v", len(cats), err)
		}
		assertCategory(t, cats[0], "Cat", name)
	}
}

// slotHookReader calls hook once, after the first read of the pointer at 0x2000.
type slotHookReader struct {
	types.MachoReader
	hook func()
}

func (r *slotHookReader) runHook() {
	if hook := r.hook; hook != nil {
		r.hook = nil
		hook()
	}
}

func (r *slotHookReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.MachoReader.ReadAt(p, off)
	if off == 0x1000 {
		r.runHook()
	}
	return n, err
}

func (r *slotHookReader) ReadAtAddr(p []byte, addr uint64) (int, error) {
	n, err := r.MachoReader.ReadAtAddr(p, addr)
	if addr == 0x2000 {
		r.runHook()
	}
	return n, err
}

// makeAddendBindFile binds the slot at 0x2000 to _target, and returns a function
// that writes the bind's addend and the address of _target to data.
func makeAddendBindFile(
	t *testing.T, data []byte, useChained bool, ordinal int,
) (*File, func(addend byte, target uint64)) {
	t.Helper()
	const sym = "_target"
	f := makeObjCParityFile(t, data, useChained)
	if useChained {
		attachBindSlot(t, f, data, bindSlotSpec{
			addr: 0x2000, useChained: true, ordinal: ordinal, sym: sym,
		})
		attachExportTrie(f, data, encodeExportTrie(sym, 0, 0x400))
		return f, func(addend byte, target uint64) {
			data[0x1003] = addend // bits 24 to 31 of the chained bind
			copy(data[0x1d00:], encodeExportTrie(sym, 0, target-0x1000))
		}
	}
	setDylib := types.BIND_OPCODE_SET_DYLIB_SPECIAL_IMM | byte(ordinal)&0xf
	attachDyldInfo(f, data, 0x2000, setDylib, sym)
	dinfo := f.DyldInfoOnly()
	copy(data[0x802:], data[0x800:0x800+dinfo.BindSize])
	data[0x800] = types.BIND_OPCODE_SET_ADDEND_SLEB
	dinfo.BindSize += 2
	dinfo.ExportOff, dinfo.ExportSize = 0x1d00, uint32(len(encodeExportTrie(sym, 0, 0x400)))
	return f, func(addend byte, target uint64) {
		data[0x801] = addend
		copy(data[0x1d00:], encodeExportTrie(sym, 0, target-0x1000))
	}
}

// A lookup that a reset overlaps must not add the old addend to the new target.
func TestResetDuringLookup(t *testing.T) {
	const self, flat = types.BIND_SPECIAL_DYLIB_SELF, types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP
	pointer := func(f *File) (uint64, error) { return f.GetSlidPointerAtAddress(0x2000) }
	objcSlot := func(f *File) (uint64, error) {
		state := f.fixupState()
		raw, err := f.readRawPointerAtAddress(0x2000, 8)
		return f.resolveSlotPointer(state, 0x2000, raw), err
	}
	swiftType := func(f *File) (uint64, error) {
		typ, err := f.readIndirectTypeDescriptor(0x2000)
		if err != nil {
			return 0, err
		}
		return typ.Address, nil
	}
	for _, tc := range []struct {
		name       string
		useChained bool
		ordinal    int
		lookup     func(*File) (uint64, error)
	}{
		{"chained_self", true, self, pointer},
		{"chained_flat", true, flat, pointer},
		{"chained_objc", true, self, objcSlot},
		{"chained_swift", true, self, swiftType},
		{"dyldinfo_self", false, self, pointer},
		{"dyldinfo_flat", false, flat, pointer},
		{"dyldinfo_objc", false, self, objcSlot},
		{"dyldinfo_swift", false, self, swiftType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			f, write := makeAddendBindFile(t, data, tc.useChained, tc.ordinal)
			reader := &slotHookReader{MachoReader: f.cr}
			f.cr = reader
			check := func(when string, want uint64) {
				t.Helper()
				if got, err := tc.lookup(f); err != nil || got != want {
					t.Errorf("%s the reset: got %#x, %v, want %#x", when, got, err, want)
				}
			}
			write(8, 0x1400)
			check("before", 0x1408)
			reader.hook = func() {
				write(0, 0x1500)
				f.ResetFixupsCache()
			}
			check("during", 0x1408)
			check("after", 0x1500)
			if reader.hook != nil {
				t.Error("the lookup did not read the slot")
			}
		})
	}
}
