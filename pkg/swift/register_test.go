package swift

import (
	"errors"
	"fmt"
	"sync"
	"testing"
)

// fakeEngine prefixes its input with its tag and the method that was called.
// Without a tag it returns nothing but err.
type fakeEngine struct {
	tag string
	err error
}

func (e fakeEngine) call(method, input string) (string, error) {
	if e.err != nil || e.tag == "" {
		return "", e.err
	}
	return e.tag + "." + method + ":" + input, nil
}

func (e fakeEngine) Demangle(s string) (string, error)       { return e.call("full", s) }
func (e fakeEngine) DemangleSimple(s string) (string, error) { return e.call("simple", s) }
func (e fakeEngine) DemangleType(s string) (string, error)   { return e.call("type", s) }

// useHost simulates a host, and restores the real one and clears the
// registration when the test ends.
func useHost(t *testing.T, force, mode string) {
	t.Helper()
	oldForce, oldMode, oldDefault := forceEngine, engineMode, defaultEngine
	t.Cleanup(func() {
		forceEngine, engineMode, defaultEngine = oldForce, oldMode, oldDefault
		RegisterEngine("", nil)
	})
	forceEngine, engineMode = force, mode
	defaultEngine = fakeEngine{tag: mode}
}

// checkCalls compares the results of the three entry points for the input "x".
func checkCalls(t *testing.T, full, simple, typ string) {
	t.Helper()
	for name, c := range map[string]struct {
		call func(string) (string, error)
		want string
	}{
		"Demangle":       {Demangle, full},
		"DemangleSimple": {DemangleSimple, simple},
		"DemangleType":   {DemangleType, typ},
	} {
		if got, err := c.call("x"); err != nil || got != c.want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, c.want)
		}
	}
}

func TestRegisterEngineDispatch(t *testing.T) {
	const pure, darwin = engineModePureGo, engineModeDarwin
	ext := [3]string{"ext.full:x", "ext.simple:x", "ext.type:x"}
	// The pure-Go DemangleType passes its input through.
	pureDefault := [3]string{"purego.full:x", "purego.simple:x", "x"}
	darwinDefault := [3]string{"darwin-cgo.full:x", "darwin-cgo.simple:x", "x"}

	for _, tc := range []struct {
		name, force, host string
		want              [3]string
		wantMode          string
	}{
		{"pure-Go host", "", pure, ext, "mine"},
		{"darwin keeps libswiftDemangle for symbols", "", darwin,
			[3]string{darwinDefault[0], darwinDefault[1], ext[2]}, darwin},
		{"darwin forced registered", engineModeRegistered, darwin, ext, "mine"},
		{"unknown force value", "other", pure, ext, "mine"},
		{"forced pure-Go", pure, pure, pureDefault, pure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useHost(t, tc.force, tc.host)
			RegisterEngine("mine", fakeEngine{tag: "ext"})
			checkCalls(t, tc.want[0], tc.want[1], tc.want[2])
			if got := EngineMode(); got != tc.wantMode {
				t.Errorf("EngineMode() = %q, want %q", got, tc.wantMode)
			}

			RegisterEngine("mine", nil)
			want := pureDefault
			if tc.host == darwin {
				want = darwinDefault
			}
			checkCalls(t, want[0], want[1], want[2])
			if got := EngineMode(); got != tc.host {
				t.Errorf("EngineMode() after clearing = %q, want %q", got, tc.host)
			}
		})
	}
}

func TestRegisterEngineNameAndReplacement(t *testing.T) {
	useHost(t, "", engineModePureGo)
	RegisterEngine("first", fakeEngine{tag: "first"})
	RegisterEngine("", fakeEngine{tag: "second"})
	checkCalls(t, "second.full:x", "second.simple:x", "second.type:x")
	if got := EngineMode(); got != engineModeRegistered {
		t.Errorf("EngineMode() = %q, want %q", got, engineModeRegistered)
	}
}

func TestRegisterEngineErrors(t *testing.T) {
	for _, mode := range []string{engineModePureGo, engineModeDarwin} {
		t.Run(mode, func(t *testing.T) {
			useHost(t, engineModeRegistered, mode)
			for _, err := range []error{ErrUnsupported, fmt.Errorf("x: %w", ErrUnsupported)} {
				RegisterEngine("", fakeEngine{err: err})
				checkCalls(t, mode+".full:x", mode+".simple:x", "x")
			}

			failure := errors.New("broken")
			RegisterEngine("", fakeEngine{err: failure})
			for _, call := range []func(string) (string, error){
				Demangle, DemangleSimple, DemangleType,
			} {
				if got, err := call("x"); got != "" || !errors.Is(err, failure) {
					t.Errorf("got %q, %v; want the engine's error", got, err)
				}
			}
		})
	}
}

func TestRegisterEngineBlobs(t *testing.T) {
	useHost(t, "", engineModePureGo)
	RegisterEngine("", fakeEngine{tag: "ext"})
	if got, want := DemangleBlob("a $sSi b"), "a ext.full:$sSi b"; got != want {
		t.Errorf("DemangleBlob = %q, want %q", got, want)
	}
	if got, want := DemangleSimpleBlob("a $sSi b"), "a ext.simple:$sSi b"; got != want {
		t.Errorf("DemangleSimpleBlob = %q, want %q", got, want)
	}

	RegisterEngine("", fakeEngine{}) // returns "" and no error
	for _, blob := range []func(string) string{DemangleBlob, DemangleSimpleBlob} {
		if got, want := blob("a $sSi b"), "a $sSi b"; got != want {
			t.Errorf("blob with empty results = %q, want %q", got, want)
		}
	}
}

// Run with -race: registration changes while every reader is busy. All three
// entry points read it on a pure-Go host, but not on a darwin-cgo one.
func TestRegisterEngineConcurrently(t *testing.T) {
	useHost(t, "", engineModePureGo)
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for i := 0; i < 100; i++ {
				RegisterEngine("", fakeEngine{tag: "ext"})
				for _, call := range []func(string) (string, error){
					Demangle, DemangleSimple, DemangleType,
				} {
					if _, err := call("$sSi"); err != nil {
						t.Error(err)
					}
				}
				EngineMode()
				RegisterEngine("", nil)
			}
		}()
	}
	group.Wait()
}
