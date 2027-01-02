package macho

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"

	"github.com/blacktop/go-macho/pkg/fixupchains"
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

// encodeSingleExportTrie builds a valid minimal dyld export trie containing one
// regular export symbol at offset (relative to image base).
func encodeSingleExportTrie(name string, offset uint64) []byte {
	var uleb []byte
	v := offset
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		uleb = append(uleb, b)
		if v == 0 {
			break
		}
	}
	rootLen := 1 + 1 + len(name) + 1
	childOff := byte(rootLen + 1)
	var out []byte
	out = append(out, 0, 1)
	out = append(out, name...)
	out = append(out, 0, childOff)
	out = append(out, byte(1+len(uleb)), 0)
	out = append(out, uleb...)
	out = append(out, 0)
	return out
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
		f.dyldInfoCacheBuilt = true
		f.dyldInfoRebaseTargets = map[uint64]uint64{}
		f.dyldInfoRebaseValues = map[uint64]struct{}{}
		f.dyldInfoBindsByAddr = map[uint64]types.Bind{}
	}
	return f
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
	putLE(t, data[0x1680:], objc.CategoryT{NameVMAddr: 0x1180, ClsVMAddr: makeChainedBind64(0)})

	putLE(t, data[0x1000:], uint64(0x2600))
	putLE(t, data[0x1010:], uint64(0x2640), uint64(0x2680))

	f := makeObjCParityFile(t, data, false,
		&types.Section{SectionHeader: types.SectionHeader{
			Seg: "__DATA", Name: "__objc_catlist", Addr: 0x2000, Size: 8,
		}},
		&types.Section{SectionHeader: types.SectionHeader{
			Seg: "__DATA", Name: "__objc_catlist2", Addr: 0x2010, Size: 16,
		}},
	)
	f.Loads = f.Loads[:len(f.Loads)-1] // replace DyldInfoOnly with real LC_DYLD_CHAINED_FIXUPS
	payload := encodeChainedFixupsPayload(t, 1, "_OBJC_CLASS_$_ExtClass")
	copy(data[0x1c00:], payload)
	f.Loads = append(f.Loads, &DyldChainedFixups{LinkEditData{
		LinkEditDataCmd: types.LinkEditDataCmd{
			LoadCmd: types.LC_DYLD_CHAINED_FIXUPS,
			Offset:  0x1c00,
			Size:    uint32(len(payload)),
		},
	}})

	if toc := f.GetObjCToc(); toc.CatList != 3 {
		t.Fatalf("GetObjCToc().CatList = %d, want 3", toc.CatList)
	}
	cats, err := f.GetObjCCategories()
	if err != nil || len(cats) != 3 {
		t.Fatalf("GetObjCCategories() len=%d err=%v", len(cats), err)
	}
	assertCategory(t, cats[0], "CatOne", "RealClass")
	assertCategory(t, cats[2], "CatExternal", "ExtClass")
	if cats[1].Name != "CatSwiftStub" || !cats[1].Class.IsSwift() ||
		cats[1].Class.ClassPtr != 0x2700 {
		t.Fatalf("cat[1] = (%q, swift=%v, ptr=%#x)",
			cats[1].Name, cats[1].Class.IsSwift(), cats[1].Class.ClassPtr)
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
	f.dyldInfoBindsByAddr[spec.addr] = types.Bind{
		Name:      spec.sym,
		Dylib:     f.LibraryOrdinalName(spec.ordinal),
		Start:     spec.addr,
		SegOffset: 0,
	}
}

func TestObjCSelfAndFlatBoundClassesResolveFullBody(t *testing.T) {
	const classSym = "_OBJC_CLASS_$_RealClass"
	exportTrie := encodeSingleExportTrie(classSym, 0x2400-0x1000)

	cases := []struct {
		name       string
		useChained bool
		ordinal    int
		localSym   bool
		wantMethod bool
		wantName   string
	}{
		{"chained_self_export_trie", true, types.BIND_SPECIAL_DYLIB_SELF, true, true, "RealClass"},
		{"chained_flat_local", true, types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP, true, true, "RealClass"},
		{"chained_flat_ext", true, types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP, false, false, "ExtOnly"},
		{"chained_external", true, 1, false, false, "ExtOnly"},
		{"dyldinfo_self_export_trie", false, types.BIND_SPECIAL_DYLIB_SELF, true, true, "RealClass"},
		{"dyldinfo_flat_local", false, types.BIND_SPECIAL_DYLIB_FLAT_LOOKUP, true, true, "RealClass"},
		{"dyldinfo_external", false, 1, false, false, "ExtOnly"},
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
			symName := "_OBJC_CLASS_$_ExtOnly"
			if tc.localSym {
				symName = classSym
				f.Loads = append(f.Loads, &DyldExportsTrie{})
				f.exptrieData = exportTrie
				f.Symtab = &Symtab{Syms: []Symbol{{Name: classSym, Type: 0x01, Sect: 0, Value: 0}}}
			}
			attachBindSlot(t, f, data, bindSlotSpec{
				addr: 0x2000, useChained: tc.useChained, ordinal: tc.ordinal, sym: symName,
			})
			assertResolvedClass(t, f, tc.wantName, tc.wantMethod)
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
	exportTrie := encodeSingleExportTrie(typeSym, 0x1400-0x1000)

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
			f.Loads = append(f.Loads, &DyldExportsTrie{})
			f.exptrieData = exportTrie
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
		textAddr = base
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
			f := makeOffsetCatlist2File(data, textAddr, dataAddr, uint32(len(payload)))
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

func makeOffsetCatlist2File(data []byte, textAddr, dataAddr uint64, dcfSize uint32) *File {
	f := &File{
		FileTOC: FileTOC{
			FileHeader: types.FileHeader{
				Magic: types.Magic64, Type: types.MH_EXECUTE, CPU: types.CPUArm64,
			},
		},
	}
	f.AddSegment(&Segment{SegmentHeader: SegmentHeader{
		LoadCmd: types.LC_SEGMENT_64, Name: "__TEXT",
		Addr: textAddr, Memsz: 0x1000, Offset: 0, Filesz: 0x1000,
	}})
	f.AddSegment(&Segment{SegmentHeader: SegmentHeader{
		LoadCmd: types.LC_SEGMENT_64, Name: "__DATA",
		Addr: dataAddr, Memsz: 0x1000, Offset: 0x1000, Filesz: 0x1000,
	}})
	f.AddSection(&types.Section{SectionHeader: types.SectionHeader{
		Seg: "__DATA", Name: "__objc_catlist", Addr: dataAddr, Size: 8,
	}})
	f.AddSection(&types.Section{SectionHeader: types.SectionHeader{
		Seg: "__DATA", Name: "__objc_catlist2", Addr: dataAddr + 0x10, Size: 8,
	}})
	f.Loads = append(f.Loads, &DyldChainedFixups{LinkEditData{
		LinkEditDataCmd: types.LinkEditDataCmd{
			LoadCmd: types.LC_DYLD_CHAINED_FIXUPS, Offset: 0x1c00, Size: dcfSize,
		},
	}})
	f.ByteOrder = binary.LittleEndian
	f.vma = &types.VMAddrConverter{
		Converter: f.convertToVMAddr, VMAddr2Offet: f.getOffset, Offet2VMAddr: f.getVMAddress,
	}
	reader := types.NewCustomSectionReader(bytes.NewReader(data), f.vma, 0, int64(len(data)))
	f.sr, f.cr = reader, reader
	return f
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

func setupExportResetFile(
	t *testing.T, data []byte, useChained bool, sym string, trieSize uint32,
) *File {
	t.Helper()
	f := makeObjCParityFile(t, data, useChained)
	if useChained {
		f.Loads = append(f.Loads, &DyldExportsTrie{LinkEditData{
			LinkEditDataCmd: types.LinkEditDataCmd{
				LoadCmd: types.LC_DYLD_EXPORTS_TRIE, Offset: 0x1d00, Size: trieSize,
			},
		}})
		attachBindSlot(t, f, data, bindSlotSpec{
			addr: 0x2000, useChained: true, ordinal: types.BIND_SPECIAL_DYLIB_SELF, sym: sym,
		})
		if _, err := f.DyldChainedFixups(); err != nil {
			t.Fatal(err)
		}
		return f
	}
	f.Loads = append(f.Loads[:len(f.Loads)-1], &DyldInfoOnly{DyldInfo: DyldInfo{
		DyldInfoCmd: types.DyldInfoCmd{
			LoadCmd: types.LC_DYLD_INFO_ONLY, ExportOff: 0x1d00, ExportSize: trieSize,
		},
	}})
	attachBindSlot(t, f, data, bindSlotSpec{
		addr: 0x2000, useChained: false, ordinal: types.BIND_SPECIAL_DYLIB_SELF, sym: sym,
	})
	return f
}

func TestConcurrentExportLookupAndReset(t *testing.T) {
	const sym = "_OBJC_CLASS_$_RealClass"
	trieA := encodeSingleExportTrie(sym, 0x2400-0x1000)
	trieB := encodeSingleExportTrie(sym, 0x2600-0x1000)

	for _, tc := range []struct {
		name       string
		useChained bool
	}{{"chained", true}, {"dyldinfo", false}} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 0x2000)
			copy(data[0x1d00:], trieA)
			f := setupExportResetFile(t, data, tc.useChained, sym, uint32(len(trieA)))
			runConcurrent(8, func() {
				_, _ = f.FindSymbolAddress("_NotAnExport")
				if tc.useChained {
					_ = f.SlidePointer(makeChainedBind64(0))
				}
			})
			if got := f.resolveSlotPointer(0x2000, makeChainedBind64(0)); got != 0x2400 {
				t.Fatalf("before reset = %#x, want 0x2400", got)
			}
			copy(data[0x1d00:], trieB)
			f.ResetFixupsCache()
			if !tc.useChained {
				f.dyldInfoCacheBuilt = true
				f.dyldInfoBindsByAddr = map[uint64]types.Bind{
					0x2000: {Name: sym, Dylib: f.LibraryOrdinalName(types.BIND_SPECIAL_DYLIB_SELF)},
				}
			}
			if got := f.resolveSlotPointer(0x2000, makeChainedBind64(0)); got != 0x2600 {
				t.Fatalf("after reset = %#x, want 0x2600", got)
			}
		})
	}
}

func TestSwiftIndirectTypeDescriptorCustomConverter(t *testing.T) {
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
			return 0x1400
		}
		return v
	}
	confs, err := f.GetSwiftProtocolConformances()
	if err != nil || len(confs) != 1 {
		t.Fatalf("GetSwiftProtocolConformances() len=%d err=%v", len(confs), err)
	}
	if conversions != 1 || confs[0].TypeRef.Name != "MyType" || confs[0].TypeRef.Address != 0x1400 {
		t.Fatalf("conversions=%d typeref=%+v, want 1 / MyType@0x1400", conversions, confs[0].TypeRef)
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

func TestObjC32BitExternalReferences(t *testing.T) {
	data := make([]byte, 0x2000)
	f := &File{
		FileTOC: FileTOC{
			FileHeader: types.FileHeader{
				Magic: types.Magic32, Type: types.MH_DYLIB, CPU: types.CPUArm,
			},
		},
	}
	f.AddSegment(&Segment{SegmentHeader: SegmentHeader{
		LoadCmd: types.LC_SEGMENT, Name: "__TEXT",
		Addr: 0x1000, Memsz: 0x1000, Offset: 0, Filesz: 0x1000,
	}})
	f.AddSegment(&Segment{SegmentHeader: SegmentHeader{
		LoadCmd: types.LC_SEGMENT, Name: "__DATA",
		Addr: 0x2000, Memsz: 0x1000, Offset: 0x1000, Filesz: 0x1000,
	}})
	f.AddSection(&types.Section{SectionHeader: types.SectionHeader{
		Seg: "__DATA", Name: "__objc_classrefs", Addr: 0x2000, Size: 8, // two 4-byte slots
	}})
	f.AddSection(&types.Section{SectionHeader: types.SectionHeader{
		Seg: "__DATA", Name: "__objc_superrefs", Addr: 0x2008, Size: 8, // two 4-byte slots
	}})
	f.Loads = append(f.Loads, &DyldInfoOnly{})
	f.ByteOrder = binary.LittleEndian
	f.vma = &types.VMAddrConverter{
		Converter: f.convertToVMAddr, VMAddr2Offet: f.getOffset, Offet2VMAddr: f.getVMAddress,
	}
	reader := types.NewCustomSectionReader(bytes.NewReader(data), f.vma, 0, int64(len(data)))
	f.sr, f.cr = reader, reader
	f.dyldInfoCacheBuilt = true
	f.dyldInfoBindsByAddr = map[uint64]types.Bind{
		0x2000: {Name: "_OBJC_CLASS_$_First", Dylib: "Foundation"},
		0x2004: {Name: "_OBJC_CLASS_$_Second", Dylib: "Foundation"},
		0x2008: {Name: "_OBJC_METACLASS_$_MetaA", Dylib: "Foundation"},
		0x200c: {Name: "_OBJC_CLASS_$_SuperB", Dylib: "Foundation"},
	}

	crefs, err := f.GetObjCClassReferences()
	if err != nil || crefs[0x2000].Name != "First" || crefs[0x2004].Name != "Second" {
		t.Fatalf("crefs=%+v err=%v", crefs, err)
	}
	srefs, err := f.GetObjCSuperReferences()
	if err != nil || srefs[0x2008].Name != "MetaA" || srefs[0x200c].Name != "SuperB" {
		t.Fatalf("srefs=%+v err=%v", srefs, err)
	}
}
