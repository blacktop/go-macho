package objcreader

import (
	"fmt"
	"strings"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/objc"
)

// GetObjCClassReferences returns a map of classes to their section data virtual memory address
func (f *Reader) GetObjCClassReferences() (map[uint64]*objc.Class, error) {
	if err := f.ensureObjCNonFragileRuntime("GetObjCClassReferences"); err != nil {
		return nil, err
	}
	return f.readObjCClassRefs("__objc_classrefs", "classref")
}

// GetObjCSuperReferences returns a map of super classes to their section data virtual memory
// address
func (f *Reader) GetObjCSuperReferences() (map[uint64]*objc.Class, error) {
	if err := f.ensureObjCNonFragileRuntime("GetObjCSuperReferences"); err != nil {
		return nil, err
	}
	return f.readObjCClassRefs("__objc_superrefs", "superref")
}

func (f *Reader) readObjCClassRefs(secName, label string) (map[uint64]*objc.Class, error) {
	clsRefs := make(map[uint64]*objc.Class)
	for _, s := range f.SegmentNames() {
		if !strings.HasPrefix(s, "__DATA") {
			continue
		}
		sec := f.Section(s, secName)
		if sec == nil {
			continue
		}
		classPtrs, err := f.readSectionPointers(sec)
		if err != nil {
			return nil, err
		}
		for _, slot := range classPtrs {
			cls, err := f.readClassSlot(slot, f.ResolveSlotPointer(slot.addr, slot.raw), f.GetObjCClass)
			if err != nil {
				if !f.HasFixups() { // nothing names the class
					continue
				}
				return nil, fmt.Errorf("failed to read objc_class_t at %s ptr: %#x; %w",
					label, slot.raw, err)
			}
			clsRefs[slot.addr] = cls
		}
	}
	return clsRefs, nil
}

// GetObjCProtoReferences maps each protocol-reference slot to its protocol.
// It returns an error if a referenced protocol is unavailable or truncated.
func (f *Reader) GetObjCProtoReferences() (map[uint64]*objc.Protocol, error) {
	if err := f.ensureObjCNonFragileRuntime("GetObjCProtoReferences"); err != nil {
		return nil, err
	}

	protRefs := make(map[uint64]*objc.Protocol)
	owned := make(ownedProtocols)

	for _, s := range f.SegmentNames() {
		if strings.HasPrefix(s, "__DATA") {
			// External references to protocols and list of ObjC protocols
			for _, secName := range []string{"__objc_protorefs", "__objc_protolist"} {
				if sec := f.Section(s, secName); sec != nil {
					if err := f.readProtoReferences(sec, protRefs, owned); err != nil {
						return nil, err
					}
				}
			}
		}
	}

	return protRefs, nil
}

func (f *Reader) readProtoReferences(
	sec *types.Section, protRefs map[uint64]*objc.Protocol, owned ownedProtocols,
) error {
	protoPtrs, err := f.readSectionPointers(sec)
	if err != nil {
		return err
	}
	for _, slot := range protoPtrs {
		addr := f.ConvertPointer(slot.raw)
		proto, err := f.getOwnedObjcProtocol(addr, owned)
		if err != nil {
			return fmt.Errorf("failed to read protocol_t at ptr: %#x (converted %#x); %w",
				slot.raw, addr, err)
		}
		if proto == nil {
			return fmt.Errorf("protocol reference at %#x is unavailable", addr)
		}
		protRefs[slot.addr] = proto
	}
	return nil
}

// GetObjCSelectorReferences returns a map of selector names to their section data virtual
// memory address
func (f *Reader) GetObjCSelectorReferences() (map[uint64]*objc.Selector, error) {
	if err := f.ensureObjCNonFragileRuntime("GetObjCSelectorReferences"); err != nil {
		return nil, err
	}

	selRefs := make(map[uint64]*objc.Selector)

	for _, s := range f.SegmentNames() {
		if strings.HasPrefix(s, "__DATA") {
			if sec := f.Section(s, "__objc_selrefs"); sec != nil { // External references to selectors
				selPtrs, err := f.readSectionPointers(sec)
				if err != nil {
					return nil, err
				}
				for _, slot := range selPtrs {
					sel := f.ConvertPointer(slot.raw)
					selName, err := f.GetCString(sel)
					if err != nil {
						return nil, fmt.Errorf("failed to read selector name cstring: %v", err)
					}
					selRefs[slot.addr] = &objc.Selector{
						VMAddr: sel,
						Name:   selName,
					}
				}
			}
		}
	}

	return selRefs, nil
}
