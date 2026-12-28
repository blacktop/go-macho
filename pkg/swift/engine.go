package swift

import (
	"errors"
	"log"
	"os"
	"strings"
	"sync/atomic"
)

const (
	engineEnvVar         = "GO_MACHO_SWIFT_ENGINE"
	debugEnvVar          = "GO_MACHO_SWIFT_DEBUG"
	engineModePureGo     = "purego"
	engineModeDarwin     = "darwin-cgo"
	engineModeRegistered = "registered"
)

var (
	forceEngine   = strings.ToLower(os.Getenv(engineEnvVar))
	defaultEngine Engine
	engineMode    string
	registered    atomic.Pointer[registration]
)

func init() {
	defaultEngine, engineMode = newEngine()
	if debug := os.Getenv(debugEnvVar); debug != "" {
		log.Printf("pkg/swift: using %s demangle engine", engineMode)
	}
}

// ErrUnsupported is returned by an Engine, possibly wrapped, for an operation or
// input it does not handle, so that a built-in engine is used instead.
var ErrUnsupported = errors.New("swift demangler does not support this operation")

// Engine is a Swift demangler. It must be safe for concurrent use.
//
// The package passes it arbitrary strings, not only mangled names. For one it
// does not recognize, a method returns ErrUnsupported, another error or the
// input unchanged, as libswiftDemangle does, but never "" with a nil error.
type Engine interface {
	// Demangle returns the fully formatted text of a mangled symbol.
	Demangle(string) (string, error)
	// DemangleSimple returns the simplified text of a mangled symbol.
	DemangleSimple(string) (string, error)
	// DemangleType returns the type name of a metadata type mangling.
	DemangleType(string) (string, error)
}

type registration struct {
	name   string
	engine Engine
}

// RegisterEngine plugs an external demangler into this package. It replaces any
// earlier registration, and a nil e removes it. EngineMode reports name, or
// "registered" if name is empty. It is safe to call concurrently.
//
// The engine is chosen in this order:
//
//  1. With GO_MACHO_SWIFT_ENGINE=purego, the pure-Go engine is always used.
//  2. DemangleType uses the registered engine on every platform.
//  3. Demangle and DemangleSimple use the registered engine where the default is
//     pure-Go (without darwin or cgo). On darwin with cgo they keep using
//     libswiftDemangle unless GO_MACHO_SWIFT_ENGINE=registered.
//
// If the registered engine returns ErrUnsupported, the call falls back to the
// engine that would have served it without a registration. Any other result,
// including an error, is returned as is. The registered engine must not call the
// package functions that dispatch to it.
func RegisterEngine(name string, e Engine) {
	if e == nil {
		registered.Store(nil)
		return
	}
	if name == "" {
		name = engineModeRegistered
	}
	registered.Store(&registration{name: name, engine: e})
}

// symbolRegistration returns the registration that serves full symbols, if any.
func symbolRegistration() *registration {
	if engineMode == engineModeDarwin && forceEngine != engineModeRegistered {
		return nil
	}
	return typeRegistration()
}

// typeRegistration returns the registration that serves type manglings, if any.
func typeRegistration() *registration {
	if forceEngine == engineModePureGo {
		return nil
	}
	return registered.Load()
}

// dispatch calls method on the engine of r, and on fallback if r is nil or its
// engine does not support the call.
func dispatch(
	r *registration,
	fallback Engine,
	method func(Engine, string) (string, error),
	input string,
) (string, error) {
	if r != nil {
		out, err := method(r.engine, input)
		if !errors.Is(err, ErrUnsupported) {
			return out, err
		}
	}
	return method(fallback, input)
}

// EngineMode names the engine that Demangle and DemangleSimple try first:
// "purego", "darwin-cgo" or the name of the registered engine. See
// RegisterEngine.
func EngineMode() string {
	if r := symbolRegistration(); r != nil {
		return r.name
	}
	return engineMode
}
