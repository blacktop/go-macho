package objcreader

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unsafe"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/objc"
)

// GetObjCCategories returns the Objective-C categories in __objc_catlist and __objc_catlist2.
func (f *Reader) GetObjCCategories() ([]objc.Category, error) {
	if err := f.ensureObjCNonFragileRuntime("GetObjCCategories"); err != nil {
		return nil, err
	}
	var categories []objc.Category
	for _, name := range f.SegmentNames() {
		if !strings.HasPrefix(name, "__DATA") {
			continue
		}
		for _, secName := range []string{"__objc_catlist", "__objc_catlist2"} {
			sec := f.Section(name, secName)
			if sec == nil {
				continue
			}
			cats, err := f.readObjCCategorySection(sec)
			if err != nil {
				return nil, err
			}
			categories = append(categories, cats...)
		}
	}
	return categories, nil
}

func (f *Reader) readObjCCategorySection(sec *types.Section) ([]objc.Category, error) {
	slots, err := f.readSectionPointers(sec)
	if err != nil {
		return nil, err
	}
	categories := make([]objc.Category, 0, len(slots))
	for _, slot := range slots {
		category, err := f.readObjCCategory(f.ResolveSlotPointer(slot.addr, slot.raw))
		if err != nil {
			return nil, err
		}
		categories = append(categories, *category)
	}
	return categories, nil
}

// pointerSlot is a pointer as stored in the image, and the address it is stored at.
type pointerSlot struct{ addr, raw uint64 }

// readSectionPointers reads a section that holds an array of raw pointers.
func (f *Reader) readSectionPointers(sec *types.Section) ([]pointerSlot, error) {
	data, err := f.readSection(sec)
	if err != nil {
		return nil, err
	}
	size := f.PointerSize()
	slots := make([]pointerSlot, sec.Size/size)
	for i := range slots {
		off := uint64(i) * size
		slots[i] = pointerSlot{addr: sec.Addr + off, raw: f.rawPointer(data[off : off+size])}
	}
	return slots, nil
}

// rawPointer decodes a stored pointer of 4 or 8 bytes.
func (f *Reader) rawPointer(data []byte) uint64 {
	if len(data) == 4 {
		return uint64(f.ByteOrder().Uint32(data))
	}
	return f.ByteOrder().Uint64(data)
}

func (f *Reader) readObjCCategory(vmaddr uint64) (*objc.Category, error) {
	offset, err := f.GetOffset(vmaddr)
	if err != nil {
		return nil, fmt.Errorf("failed to convert vmaddr: %v", err)
	}
	if _, err := f.DataReader().Seek(int64(offset), io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek to category_t at %#x: %v", vmaddr, err)
	}
	var ptr objc.CategoryT
	if err := binary.Read(f.DataReader(), f.ByteOrder(), &ptr); err != nil {
		return nil, fmt.Errorf("failed to read %T: %v", ptr, err)
	}
	category := &objc.Category{VMAddr: vmaddr}
	ptr.NameVMAddr = f.ConvertPointer(ptr.NameVMAddr)
	category.Name, err = f.GetCString(ptr.NameVMAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to read cstring: %v", err)
	}
	cls := pointerSlot{
		addr: vmaddr + uint64(unsafe.Offsetof(ptr.ClsVMAddr)), raw: ptr.ClsVMAddr,
	}
	ptr.ClsVMAddr = f.ResolveSlotPointer(cls.addr, cls.raw)
	category.Class, err = f.objcCategoryClass(cls, ptr.ClsVMAddr)
	if err != nil {
		return nil, err
	}
	if err := f.readObjCCategoryContents(category, &ptr); err != nil {
		return nil, err
	}
	category.CategoryT = ptr
	return category, nil
}

func (f *Reader) readObjCCategoryContents(category *objc.Category, ptr *objc.CategoryT) error {
	if err := f.readObjCCategoryMethods(category, ptr); err != nil {
		return err
	}
	var err error
	if ptr.ProtocolsVMAddr > 0 {
		ptr.ProtocolsVMAddr = f.ConvertPointer(ptr.ProtocolsVMAddr)
		category.Protocols, err = f.parseObjcProtocolList(ptr.ProtocolsVMAddr)
		if err != nil {
			return fmt.Errorf("failed to read protocols vmaddr: %v", err)
		}
	}
	if ptr.InstancePropertiesVMAddr > 0 {
		ptr.InstancePropertiesVMAddr = f.ConvertPointer(ptr.InstancePropertiesVMAddr)
		allowSwift := category.Class != nil && category.Class.IsSwift()
		category.Properties, err = f.getObjCPropertiesWithSwift(
			ptr.InstancePropertiesVMAddr, allowSwift)
		if err != nil {
			return fmt.Errorf("failed to get instance properties at vmaddr: %#x; %v",
				ptr.InstancePropertiesVMAddr, err)
		}
	}
	return nil
}

func (f *Reader) readObjCCategoryMethods(category *objc.Category, ptr *objc.CategoryT) error {
	var err error
	if ptr.InstanceMethodsVMAddr > 0 {
		ptr.InstanceMethodsVMAddr = f.ConvertPointer(ptr.InstanceMethodsVMAddr)
		category.InstanceMethods, err = f.GetObjCMethods(ptr.InstanceMethodsVMAddr)
		if err != nil {
			return fmt.Errorf("failed to get instance methods at vmaddr: %#x; %v",
				ptr.InstanceMethodsVMAddr, err)
		}
	}
	if ptr.ClassMethodsVMAddr > 0 {
		ptr.ClassMethodsVMAddr = f.ConvertPointer(ptr.ClassMethodsVMAddr)
		category.ClassMethods, err = f.GetObjCMethods(ptr.ClassMethodsVMAddr)
		if err != nil {
			return fmt.Errorf("failed to get class methods at vmaddr: %#x; %v",
				ptr.ClassMethodsVMAddr, err)
		}
	}
	return nil
}

func (f *Reader) isSwiftClassStub(addr uint64) bool {
	isa := make([]byte, f.PointerSize())
	if err := f.readObjCData(addr, isa); err != nil {
		return false
	}
	raw := f.rawPointer(isa)
	return raw == 1 || f.ResolveSlotPointer(addr, raw) == 1
}

func (f *Reader) objcCategoryClass(slot pointerSlot, addr uint64) (*objc.Class, error) {
	if addr != 0 {
		if _, cached := f.GetObjC(addr); !cached && f.isSwiftClassStub(addr) {
			return f.objcStubClass(slot, addr)
		}
	}
	class, err := f.readClassSlot(slot, addr, f.GetObjCClass)
	if err == nil {
		return class, nil
	}
	if !f.HasFixups() { // nothing names the class
		return &objc.Class{}, nil
	}
	return nil, fmt.Errorf("failed to read category class at vmaddr %#x (pointer at %#x): %w",
		addr, slot.addr, err)
}

// objcStubClass returns the class that a Swift class stub stands for, or only its
// name if its Swift metadata does not describe it.
func (f *Reader) objcStubClass(slot pointerSlot, stub uint64) (*objc.Class, error) {
	f.objcStubsOnce.Do(func() {
		_, f.objcStubsErr = f.appendObjCResilientClasses(nil)
	})
	if f.objcStubsErr != nil {
		return nil, fmt.Errorf("failed to read Swift class stub at %#x: %w", stub, f.objcStubsErr)
	}
	if value, ok := f.GetObjC(stub); ok {
		return value.(*objc.Class), nil
	}
	name, err := f.objcStubName(slot, stub)
	if err != nil {
		return nil, fmt.Errorf("failed to name Swift class stub at %#x: %w", stub, err)
	}
	return &objc.Class{
		Name: trimObjCClassBindPrefix(name), ClassPtr: stub, IsSwiftStable: true,
	}, nil
}

// objcStubName returns "" if nothing names the stub.
func (f *Reader) objcStubName(slot pointerSlot, stub uint64) (string, error) {
	name, bindErr := f.GetBindNameAt(slot.addr, slot.raw)
	if bindErr == nil {
		return name, nil
	}
	name, symErr := f.ObjCClassSymbol(stub)
	if name != "" {
		return name, nil
	}
	if f.BindNameUnavailable(bindErr) { // the pointer is a rebase, which has no name
		bindErr = nil
	}
	return "", errors.Join(bindErr, symErr)
}

func trimObjCClassBindPrefix(name string) string {
	name = strings.TrimPrefix(name, "_OBJC_CLASS_$_")
	return strings.TrimPrefix(name, "_OBJC_METACLASS_$_")
}

// GetObjCNonLazyCategories returns an array of Objective-C classes that implement +load
func (f *Reader) GetObjCNonLazyCategories() ([]objc.Category, error) {
	if err := f.ensureObjCNonFragileRuntime("GetObjCNonLazyCategories"); err != nil {
		return nil, err
	}

	var cats []objc.Category

	for _, s := range f.SegmentNames() {
		if strings.HasPrefix(s, "__DATA") {
			// An array of pointers to classes who implement +load
			if sec := f.Section(s, "__objc_nlcatlist"); sec != nil {
				ptrs, err := f.readSectionPointers(sec)
				if err != nil {
					return nil, err
				}
				for _, slot := range ptrs {
					ptr := f.ConvertPointer(slot.raw)
					if c, ok := f.GetObjC(ptr); ok {
						cats = append(cats, *c.(*objc.Category))
					} else {
						cat, err := f.parseCategory(ptr)
						if err != nil {
							return nil, fmt.Errorf("failed to read non-lazy category_t at vmaddr %#x: %v", ptr, err)
						}
						cats = append(cats, *cat)
						f.PutObjC(ptr, cat)
					}
				}
			}
		}
	}

	return cats, nil
}

func (f *Reader) parseCategory(vmaddr uint64) (*objc.Category, error) {

	if err := f.DataReader().SeekToAddr(vmaddr); err != nil {
		return nil, fmt.Errorf("failed to seek to objc category vmaddr: %#x; %v", vmaddr, err)
	}

	var categoryPtr objc.CategoryT
	if err := binary.Read(f.DataReader(), f.ByteOrder(), &categoryPtr); err != nil {
		return nil, fmt.Errorf("failed to read %T: %v", categoryPtr, err)
	}

	categoryPtr.NameVMAddr = f.ConvertPointer(categoryPtr.NameVMAddr)
	categoryPtr.ClsVMAddr = f.ConvertPointer(categoryPtr.ClsVMAddr)
	categoryPtr.InstanceMethodsVMAddr = f.ConvertPointer(categoryPtr.InstanceMethodsVMAddr)
	categoryPtr.ClassMethodsVMAddr = f.ConvertPointer(categoryPtr.ClassMethodsVMAddr)
	categoryPtr.ProtocolsVMAddr = f.ConvertPointer(categoryPtr.ProtocolsVMAddr)
	categoryPtr.InstancePropertiesVMAddr = f.ConvertPointer(categoryPtr.InstancePropertiesVMAddr)

	name, err := f.GetCString(categoryPtr.NameVMAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to read cstring: %v", err)
	}

	return &objc.Category{
		Name:      name,
		VMAddr:    vmaddr,
		CategoryT: categoryPtr,
	}, nil
}
