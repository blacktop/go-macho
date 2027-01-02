package objcreader

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/objc"
)

// HasObjC returns true if MachO contains Objective-C metadata.
func (f *Reader) HasObjC() bool {
	return f.hasObjCNonFragileRuntime() || f.hasObjCFragileRuntime()
}

// HasPlusLoadMethod returns true if MachO contains a __objc_nlclslist or __objc_nlcatlist section
func (f *Reader) HasPlusLoadMethod() bool {
	// TODO add the old way of detecting from dyld3/MachOAnalyzer.cpp
	for _, s := range f.SegmentNames() {
		if strings.HasPrefix(s, "__DATA") {
			if sec := f.Section(s, "__objc_nlclslist"); sec != nil {
				return true
			}
			if sec := f.Section(s, "__objc_nlcatlist"); sec != nil {
				return true
			}
		}
	}
	return false
}

// HasObjCMessageReferences returns true if MachO contains a __objc_msgrefs section
func (f *Reader) HasObjCMessageReferences() bool {
	for _, s := range f.SegmentNames() {
		if strings.HasPrefix(s, "__DATA") {
			if sec := f.Section(s, "__objc_msgrefs"); sec != nil {
				return true
			}
		}
	}
	if sec := f.Section("__OBJC", "__message_refs"); sec != nil {
		return true
	}
	return false
}

// GetObjCToc returns a table of contents of the ObjC objects in the MachO
func (f *Reader) GetObjCToc() objc.Toc {
	var oInfo objc.Toc
	for _, sec := range f.Sections() {
		if strings.HasPrefix(sec.Seg, "__DATA") {
			switch sec.Name {
			case "__objc_classlist":
				oInfo.ClassList = sec.Size / f.PointerSize()
			case "__objc_nlclslist":
				oInfo.NonLazyClassList = sec.Size / f.PointerSize()
			case "__objc_catlist", "__objc_catlist2":
				oInfo.CatList += sec.Size / f.PointerSize()
			case "__objc_nlcatlist":
				oInfo.NonLazyCatList = sec.Size / f.PointerSize()
			case "__objc_protolist":
				oInfo.ProtoList = sec.Size / f.PointerSize()
			case "__objc_classrefs":
				oInfo.ClassRefs = sec.Size / f.PointerSize()
			case "__objc_superrefs":
				oInfo.SuperRefs = sec.Size / f.PointerSize()
			case "__objc_selrefs":
				oInfo.SelRefs = sec.Size / f.PointerSize()
			}
		} else if strings.EqualFold(sec.Seg, "__OBJC") {
			if strings.EqualFold(sec.Name, "__message_refs") {
				oInfo.SelRefs += sec.Size / 4
			} else if strings.EqualFold(sec.Name, "__class") {
				oInfo.ClassList += sec.Size / 48
			} else if strings.EqualFold(sec.Name, "__protocol") {
				oInfo.ProtoList += sec.Size / 20
			}
		}
	}
	return oInfo
}

// GetObjCImageInfo returns the parsed __objc_imageinfo data
func (f *Reader) GetObjCImageInfo() (*objc.ImageInfo, error) {
	if err := f.ensureObjCNonFragileRuntime("GetObjCImageInfo"); err != nil {
		return nil, err
	}

	for _, s := range f.SegmentNames() {
		if strings.HasPrefix(s, "__DATA") {
			if sec := f.Section(s, "__objc_imageinfo"); sec != nil {
				return f.readImageInfo(sec)
			}
		}
	}
	return nil, fmt.Errorf(
		"macho does not contain __objc_imageinfo section: %w",
		ErrObjcSectionNotFound)
}

func (f *Reader) readImageInfo(sec *types.Section) (*objc.ImageInfo, error) {
	off, err := f.GetOffset(sec.Addr)
	if err != nil {
		return nil, fmt.Errorf("failed to convert vmaddr: %v", err)
	}
	if _, err := f.DataReader().Seek(int64(off), io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek to %s addr %#x: %v", sec.Name, sec.Addr, err)
	}
	dat, err := f.readSectionHere(sec)
	if err != nil {
		return nil, err
	}
	var imgInfo objc.ImageInfo
	if err := binary.Read(bytes.NewReader(dat), f.ByteOrder(), &imgInfo); err != nil {
		return nil, fmt.Errorf("failed to read %T: %v", imgInfo, err)
	}
	return &imgInfo, nil
}

// GetObjCClassNames returns a map of section data virtual memory address to their class names
func (f *Reader) GetObjCClassNames() (map[uint64]string, error) {
	if err := f.ensureObjCNonFragileRuntime("GetObjCClassNames"); err != nil {
		return nil, err
	}

	// Names for locally implemented classes
	return f.readStringPool("__objc_classname")
}

// GetObjCMethodNames returns a map of section data virtual memory addresses to their method names
func (f *Reader) GetObjCMethodNames() (map[uint64]string, error) {
	if err := f.ensureObjCNonFragileRuntime("GetObjCMethodNames"); err != nil {
		return nil, err
	}

	// Method names for locally implemented methods
	return f.readStringPool("__objc_methname")
}

// readStringPool returns the ASCII strings of a __TEXT section by address.
func (f *Reader) readStringPool(name string) (map[uint64]string, error) {
	names := make(map[uint64]string)
	sec := f.Section("__TEXT", name)
	if sec == nil {
		return names, nil
	}
	dat, err := f.readSection(sec)
	if err != nil {
		return nil, err
	}
	addr := sec.Addr
	for {
		s, rest, ok := bytes.Cut(dat, []byte{0})
		if !ok {
			return names, nil
		}
		if len(s) > 0 && types.IsASCII(string(s)) {
			names[addr] = string(s)
		}
		addr += uint64(len(s)) + 1
		dat = rest
	}
}
