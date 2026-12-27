package objcreader_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/objc"
)

func TestObjCClassCycle(t *testing.T) {
	const first, second = uint64(0x2600), uint64(0x2900)
	for _, tc := range []struct {
		name                   string
		firstLinks, otherLinks objc.ObjcClass64
	}{
		{name: "own superclass", firstLinks: objc.ObjcClass64{SuperclassVMAddr: first}},
		{name: "own isa", firstLinks: objc.ObjcClass64{IsaVMAddr: first}},
		{
			name:       "superclass of superclass",
			firstLinks: objc.ObjcClass64{SuperclassVMAddr: second},
			otherLinks: objc.ObjcClass64{SuperclassVMAddr: first},
		},
		{
			name:       "isa of superclass",
			firstLinks: objc.ObjcClass64{SuperclassVMAddr: second},
			otherLinks: objc.ObjcClass64{IsaVMAddr: first},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, data := issue93SelectionFixture(t)
			tc.firstLinks.DataVMAddrAndFastFlags = 0x2700
			tc.otherLinks.DataVMAddrAndFastFlags = 0x2700
			writeLETestData(t, data[0x1600:], tc.firstLinks)
			writeLETestData(t, data[0x1900:], tc.otherLinks)
			binary.LittleEndian.PutUint32(data[0x1700:], 0) // neither root nor meta

			for name, read := range map[string]func() error{
				"class":  func() error { _, err := f.GetObjCClass(first); return err },
				"class2": func() error { _, err := f.GetObjCClass2(first); return err },
				"list":   func() error { return callNoArg(f.GetObjCClasses) },
			} {
				err := read()
				if err == nil || !strings.Contains(err.Error(), "cycle at vmaddr 0x2600") {
					t.Errorf("%s: err = %v, want the cycle at 0x2600", name, err)
				}
			}
			if _, ok := f.GetObjC(first); ok {
				t.Error("cyclic class was cached")
			}
		})
	}
}

func TestObjCProtocolCycle(t *testing.T) {
	data := protocolBoundsFixture(t, 0x1360, 96, 0)
	binary.LittleEndian.PutUint64(data[0x370:], 0x1330) // the list holding the protocol itself
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	for name, read := range map[string]func() error{
		"protocols":  func() error { return callNoArg(f.GetObjCProtocols) },
		"references": func() error { return callNoArg(f.GetObjCProtoReferences) },
		"classes":    func() error { return callNoArg(f.GetObjCClasses) },
	} {
		err := read()
		if err == nil || !strings.Contains(err.Error(), "cycle at vmaddr 0x1360") {
			t.Errorf("%s: err = %v, want the cycle at 0x1360", name, err)
		}
	}
}

// sharedProtocolsFixture has count protocols, each adopting the next one twice.
func sharedProtocolsFixture(t *testing.T, count, base, stride uint64) *macho.File {
	t.Helper()
	data := make([]byte, 0x3000)
	copy(data[0x200:], "Shared\x00")
	for i := uint64(0); i < count; i++ {
		record := objc.ProtocolT{NameVMAddr: 0x200, Size: 72}
		addr := base + i*stride
		if i < count-1 {
			record.ProtocolsVMAddr = addr + 0x60
			writeLETestData(t, data[addr+0x60:], uint64(2), addr+stride, addr+stride)
		}
		writeLETestData(t, data[addr:], record)
	}
	f := newObjCTestFile(t, data, objcSection("__DATA", "__objc_protolist"))
	writeLETestData(t, data[0x100:], base)
	f.Sections[0].Addr, f.Sections[0].Size = 0x100, 8
	return reopenFixture(t, f, data, macho.FileConfig{CacheReader: identityReader(data)})
}

// chainFixture has count records of the given stride in section, each linked to
// the next by link.
func chainFixture(
	t *testing.T, section string, count, stride int, link func(data []byte, next uint64),
) *macho.File {
	t.Helper()
	const base = 0x1000
	data := make([]byte, base+count*stride)
	copy(data[0x200:], "Chain\x00")
	writeLETestData(t, data[0x300:], objc.ClassRO64{NameVMAddr: 0x200})
	for i := 0; i < count; i++ {
		var next uint64
		if i+1 < count {
			next = uint64(base + (i+1)*stride)
		}
		link(data[base+i*stride:], next)
	}
	f := newObjCTestFile(t, data, objcSection("__DATA", section))
	writeLETestData(t, data[0x100:], uint64(base))
	f.Sections[0].Addr, f.Sections[0].Size = 0x100, 8
	return reopenFixture(t, f, data, macho.FileConfig{CacheReader: identityReader(data)})
}

func TestObjCNestingDepth(t *testing.T) {
	classes := func(count int) error {
		return callNoArg(chainFixture(t, "__objc_classlist", count, 40,
			func(data []byte, next uint64) {
				writeLETestData(t, data, objc.ObjcClass64{
					SuperclassVMAddr: next, DataVMAddrAndFastFlags: 0x300,
				})
			}).GetObjCClasses)
	}
	protocols := func(count int) error {
		return callNoArg(chainFixture(t, "__objc_protolist", count, 0x60,
			func(data []byte, next uint64) {
				record := objc.ProtocolT{NameVMAddr: 0x200, Size: 72}
				if next != 0 {
					record.ProtocolsVMAddr = next - 0x18 // the list ends this record
					writeLETestData(t, data[0x48:], uint64(1), next)
				}
				writeLETestData(t, data[:0x48], record)
			}).GetObjCProtocols)
	}
	for name, read := range map[string]func(int) error{"classes": classes, "protocols": protocols} {
		if err := read(1024); err != nil {
			t.Errorf("1024 nested %s: %v", name, err)
		}
		err := read(1025)
		if err == nil || !strings.Contains(err.Error(), "below 1024 others") {
			t.Errorf("1025 nested %s: err = %.200v", name, err)
		}
	}
}

func onlyProtocol(t *testing.T, f *macho.File) objc.Protocol {
	t.Helper()
	protocols, err := f.GetObjCProtocols()
	if err != nil || len(protocols) != 1 {
		t.Fatalf("protocols = %d, err = %v", len(protocols), err)
	}
	return protocols[0]
}

// Reading a protocol once per adopter would take 2^40 reads.
func TestObjCSharedProtocolsAreReadOnce(t *testing.T) {
	const count, stride = 40, 0x80
	protocol := onlyProtocol(t, sharedProtocolsFixture(t, count, 0x1000, stride))
	depth := 1
	for p := &protocol; len(p.Prots) > 0; p = &p.Prots[1] {
		if len(p.Prots) != 2 || p.Prots[0].Ptr != p.Ptr+stride || p.Prots[1].Ptr != p.Ptr+stride {
			t.Fatalf("protocol at %#x adopts %d protocols", p.Ptr, len(p.Prots))
		}
		depth++
	}
	if depth != count {
		t.Fatalf("depth = %d, want %d", depth, count)
	}
}

func TestObjCCachedProtocolIsIndependent(t *testing.T) {
	data := protocolBoundsFixture(t, 0x1360, 96, 0)
	binary.LittleEndian.PutUint64(data[0x360:], 0x1280) // isa
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if first := onlyProtocol(t, f); first.Isa != nil {
		t.Fatalf("isa = %v before the class is cached", first.Isa)
	}
	refs, err := f.GetObjCProtoReferences()
	if err != nil || len(refs) != 1 {
		t.Fatalf("references = %v, err = %v", refs, err)
	}
	refs[0x1208].Name = "changed by the caller"

	class := &objc.Class{Name: "Protocol"}
	f.PutObjC(0x1280, class)
	if again := onlyProtocol(t, f); again.Name != "ReferencedProtocol" || again.Isa != class {
		t.Fatalf("name = %q, isa = %v", again.Name, again.Isa)
	}
}

func TestObjCEmptyPreattachedList(t *testing.T) {
	f, data := issue93SelectionFixture(t)
	writeLETestData(t, data[0x1700:], objc.ClassRO64{
		Flags: objc.RO_ROOT, NameVMAddr: 0x15a0, BaseMethodsVMAddr: 0x2a00 | 1,
	})
	writeLETestData(t, data[0x1a00:], objc.EntryList{Entsize: 8})
	_, err := f.GetObjCClass(0x2600)
	if err == nil || !strings.Contains(err.Error(), "entry_list_t at 0x2a00 has no entries") {
		t.Fatalf("err = %v", err)
	}
}

func TestObjCPreattachedListPastFile(t *testing.T) {
	for _, tc := range []struct {
		count uint32
		want  string
	}{
		{1000, "no file data at address 0x2a00 with size 0x1f48"},
		{1<<32 - 1, "count too large: 4294967295"},
	} {
		f, data := issue93SelectionFixture(t)
		writeLETestData(t, data[0x1700:], objc.ClassRO64{
			Flags: objc.RO_ROOT, NameVMAddr: 0x15a0, BaseMethodsVMAddr: 0x2a00 | 1,
		})
		writeLETestData(t, data[0x1a00:], objc.EntryList{Entsize: 8, Count: tc.count})
		if _, err := f.GetObjCClass(0x2600); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%d entries: err = %v, want %q", tc.count, err, tc.want)
		}
	}
}

// The class that is the Isa of both protocols is read before them.
func TestObjCAdoptedProtocolIsa(t *testing.T) {
	const adopted = uint64(0x1460)
	data := protocolBoundsFixture(t, 0x1360, 96, 0)
	put := func(offset uint64, value any) { writeLETestData(t, data[offset:], value) }
	sections := types.FileHeaderSize64 + binary.Size(types.Segment64{})
	protolist := sections + binary.Size(types.Section64{})
	binary.LittleEndian.PutUint64(data[protolist+40:], 16) // section size
	put(0x210, adopted)
	put(0x360, uint64(0x1280)) // isa
	put(0x370, uint64(0x1440)) // adopted protocols
	put(0x440, []uint64{1, adopted})
	put(0x460, objc.ProtocolT{IsaVMAddr: 0x1280, NameVMAddr: 0x1400, Size: 96})

	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := callNoArg(f.GetObjCClasses); err != nil {
		t.Fatal(err)
	}
	protocols, err := f.GetObjCProtocols()
	if err != nil || len(protocols) != 2 || len(protocols[0].Prots) != 1 {
		t.Fatalf("protocols = %+v, err = %v", protocols, err)
	}
	class, _ := f.GetObjC(0x1280)
	for name, protocol := range map[string]objc.Protocol{
		"outer": protocols[0], "adopted": protocols[0].Prots[0], "listed": protocols[1],
	} {
		if any(protocol.Isa) != class {
			t.Errorf("%s protocol has isa %p, want %p", name, protocol.Isa, class)
		}
	}
}

func TestObjCAdoptedProtocolIsIndependent(t *testing.T) {
	f := sharedProtocolsFixture(t, 3, 0x1000, 0x80)
	// The first read fills the cache and the second is served from it.
	for _, read := range []string{"first", "second"} {
		protocol := onlyProtocol(t, f)
		protocol.Prots[0].Name = "caller"
		protocol.Prots[1].Prots[0].Name = "caller"
		again := onlyProtocol(t, f)
		if name := again.Prots[0].Name; name != "Shared" {
			t.Errorf("%s read: adopted protocol is now named %q", read, name)
		}
		if name := again.Prots[1].Prots[0].Name; name != "Shared" {
			t.Errorf("%s read: protocol adopted by it is now named %q", read, name)
		}
	}
}

// adoptedReferencesFixture has three __objc_protorefs slots at 0x100, for the
// protocols first, second and first. Both adopt a protocol that adopts another.
func adoptedReferencesFixture(t *testing.T, first, second uint64) *macho.File {
	t.Helper()
	const adopted, inner = uint64(0x1800), uint64(0x1900)
	data := make([]byte, 0x2000)
	copy(data[0x200:], "Shared\x00")
	for addr, adopts := range map[uint64]uint64{
		first: adopted, second: adopted, adopted: inner, inner: 0,
	} {
		record := objc.ProtocolT{NameVMAddr: 0x200, Size: 72}
		if adopts != 0 {
			record.ProtocolsVMAddr = addr + 0x60
			writeLETestData(t, data[addr+0x60:], uint64(1), adopts)
		}
		writeLETestData(t, data[addr:], record)
	}
	f := newObjCTestFile(t, data, objcSection("__DATA", "__objc_protorefs"))
	writeLETestData(t, data[0x100:], first, second, first)
	f.Sections[0].Addr, f.Sections[0].Size = 0x100, 24
	return reopenFixture(t, f, data, macho.FileConfig{CacheReader: identityReader(data)})
}

func threeProtoReferences(t *testing.T, f *macho.File) (a, b, c *objc.Protocol) {
	t.Helper()
	refs, err := f.GetObjCProtoReferences()
	if err != nil || len(refs) != 3 {
		t.Fatalf("references = %v, err = %v", refs, err)
	}
	return refs[0x100], refs[0x108], refs[0x110]
}

func TestObjCProtoReferencesShareAdoptedProtocols(t *testing.T) {
	const first, second = uint64(0x1000), uint64(0x1100)
	f := adoptedReferencesFixture(t, first, second)
	inner := func(p *objc.Protocol) *objc.Protocol { return &p.Prots[0].Prots[0] }

	a, b, c := threeProtoReferences(t, f)
	if a.Ptr != first || b.Ptr != second || c.Ptr != first {
		t.Errorf("references = %#x, %#x, %#x", a.Ptr, b.Ptr, c.Ptr)
	}
	if inner(a) != inner(b) || inner(a) != inner(c) {
		t.Error("the adopted protocol was copied once per reference")
	}
	if a == c {
		t.Error("two references to one protocol share the protocol itself")
	}

	inner(a).Name = "caller"
	if again, _, _ := threeProtoReferences(t, f); inner(again).Name != "Shared" {
		t.Error("a later call returned the caller's change")
	}
}

// largePreattachedListFixture has a class whose methods are the last of count
// preattached lists. The other entries are zero. The file ends cut bytes before
// the entries do.
func largePreattachedListFixture(t *testing.T, count uint32, cut int) *macho.File {
	t.Helper()
	const list, methods, entrySize = 0x3000, 0x2500, 8 // the list is appended
	f, data := issue93SelectionFixture(t)
	end := list + binary.Size(objc.EntryList{}) + int(count)*entrySize
	size := uint64(end - 0x2000)
	data = append(data, make([]byte, end-list)...)
	writeLETestData(t, data[0x1700:], objc.ClassRO64{
		Flags: objc.RO_ROOT, NameVMAddr: 0x15a0, BaseMethodsVMAddr: list | 1,
	})
	writeLETestData(t, data[list-0x1000:], objc.EntryList{Entsize: entrySize, Count: count})
	last := end - entrySize
	writeLETestData(t, data[last-0x1000:], int64(methods-last)<<16)
	segment := f.Segment("__DATA")
	segment.Memsz, segment.Filesz = size, size
	return reopenFixture(t, f, data[:len(data)-cut])
}

func requireOrdinaryClass(t *testing.T, class *objc.Class) {
	t.Helper()
	if class.Name != "Ordinary" || len(class.InstanceMethods) != 1 ||
		class.InstanceMethods[0].Name != "performAction" {
		t.Errorf("class = %+v", class)
	}
}

func TestObjCPreattachedListCount(t *testing.T) {
	for _, count := range []uint32{1, 2, 1<<20 + 1} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			class, err := largePreattachedListFixture(t, count, 0).GetObjCClass(0x2600)
			if err != nil {
				t.Fatal(err)
			}
			requireOrdinaryClass(t, class)
		})
	}
}

func TestObjCPreattachedListTruncated(t *testing.T) {
	const count = 1<<20 + 1
	_, err := largePreattachedListFixture(t, count, 1).GetObjCClass(0x2600)
	if err == nil || !strings.Contains(err.Error(), "failed to read the last of 1048577 entries") {
		t.Errorf("file cut in the last entry: err = %v", err)
	}
	f := largePreattachedListFixture(t, count, 0)
	f.Segment("__DATA").Filesz--
	_, err = f.GetObjCClass(0x2600)
	if err == nil || !strings.Contains(err.Error(), "entry_list_t count too large: 1048577: "+
		"no file data at address 0x3000 with size 0x800010") {
		t.Errorf("segment cut in the last entry: err = %v", err)
	}
}

// The list ends past the largest address.
func TestObjCPreattachedListWraps(t *testing.T) {
	const list = 1<<64 - 0x100
	data := make([]byte, 0x1000)
	copy(data[0x200:], "Wrapped\x00")
	writeLETestData(t, data[0x300:], objc.ClassRO64{NameVMAddr: 0x200, BaseMethodsVMAddr: list | 1})
	writeLETestData(t, data[0x400:], objc.ObjcClass64{DataVMAddrAndFastFlags: 0x300})
	writeLETestData(t, data[0x500:], objc.EntryList{Entsize: 8, Count: 1<<32 - 1})
	vma := &types.VMAddrConverter{VMAddr2Offet: func(addr uint64) (uint64, error) {
		if addr >= list {
			return addr - list + 0x500, nil
		}
		return addr, nil
	}}
	reader := types.NewCustomSectionReader(bytes.NewReader(data), vma, 0, int64(len(data)))
	f := newObjCTestFile(t, data, objcSection("__DATA", "__objc_classlist"))
	f = reopenFixture(t, f, data, macho.FileConfig{CacheReader: reader})
	_, err := f.GetObjCClass(0x400)
	if err == nil || !strings.Contains(err.Error(), "count too large: 4294967295: file data range "+
		"at address 0xffffffffffffff00 with size 0x800000000 overflows") {
		t.Errorf("err = %v", err)
	}
}

// endReader returns err with the data of a read that reaches the end of the
// file, less the last cut bytes.
type endReader struct {
	*bytes.Reader
	cut int
	err error
}

func (r endReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.Reader.ReadAt(p, off)
	if n == len(p) && off+int64(n) == r.Size() {
		return n - r.cut, r.err
	}
	return n, err
}

// preattachedListAtEOF returns an image whose last 8 bytes are the only entry of
// the preattached list that has the methods of the class at 0x2600.
func preattachedListAtEOF(t *testing.T) []byte {
	t.Helper()
	f, data := issue93SelectionFixture(t)
	header := types.FileHeader{
		Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_EXECUTE, NCommands: 2,
	}
	header.SizeCommands = header.NCommands * uint32(binary.Size(types.Segment64{}))
	off := header.Put(data, binary.LittleEndian)
	for _, segment := range f.Segments() {
		segment.Len, segment.Nsect = uint32(binary.Size(types.Segment64{})), 0
		off += segment.Put64(data[off:], binary.LittleEndian)
	}
	writeLETestData(t, data[0x1700:], objc.ClassRO64{
		Flags: objc.RO_ROOT, NameVMAddr: 0x15a0, BaseMethodsVMAddr: 0x2ff0 | 1,
	})
	writeLETestData(t, data[0x1ff0:], objc.EntryList{Entsize: 8, Count: 1})
	writeLETestData(t, data[0x1ff8:], int64(0x2500-0x2ff8)<<16)
	return data
}

func requireLastEntryError(t *testing.T, err, cause error) {
	t.Helper()
	want := "failed to read the last of 1 entries at 0x2ff8: " + cause.Error()
	if err == nil || !strings.HasSuffix(err.Error(), want) {
		t.Errorf("err = %v, want %q", err, want)
	}
}

func TestObjCPreattachedListAtEOF(t *testing.T) {
	data := preattachedListAtEOF(t)
	broken := errors.New("broken disk")
	for _, tc := range []struct {
		name string
		cut  int
		err  error
		want error
	}{
		{name: "all data"},
		{name: "all data and EOF", err: io.EOF},
		{name: "all data and another error", err: broken, want: broken},
		{name: "short", cut: 1, want: io.ErrUnexpectedEOF},
		{name: "short and EOF", cut: 1, err: io.EOF, want: io.EOF},
		{name: "short and another error", cut: 1, err: broken, want: broken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := macho.NewFile(endReader{bytes.NewReader(data), tc.cut, tc.err})
			if err != nil {
				t.Fatal(err)
			}
			class, err := f.GetObjCClass(0x2600)
			if tc.want != nil {
				requireLastEntryError(t, err, tc.want)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			requireOrdinaryClass(t, class)
		})
	}
}

// The file itself ends one byte before the entry does.
func TestObjCPreattachedListCutAtEOF(t *testing.T) {
	data := preattachedListAtEOF(t)
	f, err := macho.NewFile(bytes.NewReader(data[:len(data)-1]))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.GetObjCClass(0x2600)
	requireLastEntryError(t, err, io.EOF)
}
