//go:build darwin && cgo

package swift

/*
#include <stdlib.h>
#include <dlfcn.h>

// Both functions return the length of the demangled name, even if it did not
// fit in the output buffer, or 0 if the input is not a mangled name.
typedef size_t (*swift_demangle_fn)(const char *MangledName, char *OutputBuffer, size_t Length);

static void *openSwiftDemangle(void) {
    return dlopen("/usr/lib/swift/libswiftDemangle.dylib", RTLD_LAZY);
}

static swift_demangle_fn findDemangledName(void *handle) {
    return (swift_demangle_fn)dlsym(handle, "swift_demangle_getDemangledName");
}

static swift_demangle_fn findSimplifiedDemangledName(void *handle) {
    return (swift_demangle_fn)dlsym(handle, "swift_demangle_getSimplifiedDemangledName");
}

static size_t callSwiftDemangle(
    swift_demangle_fn fn, const char *input, char *output, size_t length) {
    return fn(input, output, length);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"
)

const cgoBufferSize = 4096

// cgoBufferPool reuses the output buffers, which fit all but the longest names.
var cgoBufferPool = sync.Pool{
	New: func() any { return new([cgoBufferSize]byte) },
}

// swiftDemangleLibrary holds the functions of libswiftDemangle.dylib.
type swiftDemangleLibrary struct {
	full       C.swift_demangle_fn
	simplified C.swift_demangle_fn
	err        error
}

// loadSwiftDemangle opens the library once and never closes it.
var loadSwiftDemangle = sync.OnceValue(func() swiftDemangleLibrary {
	handle := C.openSwiftDemangle()
	if handle == nil {
		return swiftDemangleLibrary{err: errors.New("libswiftDemangle.dylib not found")}
	}
	return swiftDemangleLibrary{
		full:       C.findDemangledName(handle),
		simplified: C.findSimplifiedDemangledName(handle),
	}
})

type darwinEngine struct{}

func newEngine() (engine, string) {
	if forceEngine == engineModePureGo {
		return newPureGoEngine(), engineModePureGo
	}
	return newDarwinEngine(), engineModeDarwin
}

func newDarwinEngine() engine {
	return &darwinEngine{}
}

func (e *darwinEngine) Demangle(input string) (string, error) {
	library := loadSwiftDemangle()
	return library.demangle(library.full, input)
}

func (e *darwinEngine) DemangleSimple(input string) (string, error) {
	library := loadSwiftDemangle()
	return library.demangle(library.simplified, input)
}

func (e *darwinEngine) DemangleType(input string) (string, error) {
	// NOTE: This method is NOT used by the public DemangleType() API,
	// which always uses the pure-Go engine instead. Apple's libswiftDemangle.dylib
	// doesn't support metadata-specific encodings (e.g., I* function type signatures
	// found in __swift5_capture sections). This method is only here to satisfy the
	// engine interface and may work for simple type codes like "Si" or "SS".
	//
	// Type demangling uses the same getDemangledName function
	// The Swift runtime handles both symbols and types through the same entry point
	return e.Demangle(input)
}

func (l swiftDemangleLibrary) demangle(fn C.swift_demangle_fn, input string) (string, error) {
	if input == "" {
		return "", fmt.Errorf("empty input")
	}
	if input[0] == 0 { // empty as a C string
		return "", errors.New("invalid arguments")
	}
	if l.err != nil {
		return "", l.err
	}
	if fn == nil {
		return "", errors.New("swift demangle call failed")
	}

	cstr := C.CString(input)
	defer C.free(unsafe.Pointer(cstr))

	pooled := cgoBufferPool.Get().(*[cgoBufferSize]byte)
	defer cgoBufferPool.Put(pooled)

	out := pooled[:]
	length := callSwiftDemangle(fn, cstr, out)
	if length >= len(out) {
		// The name was cut to fit, but length is what it needs.
		out = make([]byte, length+1)
		length = callSwiftDemangle(fn, cstr, out)
	}
	if length == 0 { // not a mangled name
		return input, nil
	}
	return C.GoString((*C.char)(unsafe.Pointer(&out[0]))), nil
}

func callSwiftDemangle(fn C.swift_demangle_fn, input *C.char, out []byte) int {
	return int(C.callSwiftDemangle(
		fn, input, (*C.char)(unsafe.Pointer(&out[0])), C.size_t(len(out))))
}
