//go:build darwin && cgo

package swift

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// longSymbol is the mangled function main.aaa… whose name has length letters.
func longSymbol(length int) (mangled, demangled string) {
	name := strings.Repeat("a", length)
	return fmt.Sprintf("$s4main%d%syyF", length, name), "main." + name + "() -> ()"
}

func TestDarwinDemangleLongNames(t *testing.T) {
	engine := newDarwinEngine()
	overhead := len("main.() -> ()")
	for _, length := range []int{
		cgoBufferSize - 1, cgoBufferSize, cgoBufferSize + 1,
		cgoBufferSize + 10, cgoBufferSize + 11, 10 * cgoBufferSize, // 10 and 11: simplified
	} {
		mangled, want := longSymbol(length - overhead)
		got, err := engine.Demangle(mangled)
		if err != nil || got != want {
			t.Errorf("name of %d bytes was demangled to %d bytes, err = %v", length, len(got), err)
		}
		// The simplified name has neither the module nor the result.
		want = strings.TrimSuffix(strings.TrimPrefix(want, "main."), " -> ()")
		simple, err := engine.DemangleSimple(mangled)
		if err != nil || simple != want {
			t.Errorf("simple name of %d bytes was demangled to %d bytes, err = %v",
				len(want), len(simple), err)
		}
	}
}

func TestDarwinDemangleInvalidInput(t *testing.T) {
	engine := newDarwinEngine()
	if got, err := engine.Demangle("_main"); err != nil || got != "_main" {
		t.Errorf("unmangled name = %q, %v", got, err)
	}
	for input, want := range map[string]string{"": "empty input", "\x00$s": "invalid arguments"} {
		if _, err := engine.Demangle(input); err == nil || err.Error() != want {
			t.Errorf("%q: err = %v, want %q", input, err, want)
		}
	}
}

// Names of different lengths must not leave bytes in each other's buffers.
func TestDarwinDemangleConcurrently(t *testing.T) {
	engine := newDarwinEngine()
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		worker := worker
		group.Add(1)
		go func() {
			defer group.Done()
			for i := 0; i < 50; i++ {
				mangled, want := longSymbol(1 + (worker*977+i*131)%6000)
				if got, err := engine.Demangle(mangled); err != nil || got != want {
					t.Errorf("name of %d bytes was demangled to %d bytes, err = %v",
						len(want), len(got), err)
				}
			}
		}()
	}
	group.Wait()
}

func TestDarwinEngineMatchesPureGo(t *testing.T) {
	darwin := newDarwinEngine()
	pure := newPureGoEngine()

	// Skip parity checks when the pure-Go engine is currently a stub.
	if out, err := pure.Demangle("_$sSaySiG"); err != nil || out == "_$sSaySiG" {
		t.Skip("pure-Go Swift demangler not yet available; skipping parity test")
	}

	testCases := []struct {
		symbol    string
		supported bool
	}{
		{"_$s16DemangleFixtures7CounterC5valueSivg", true},
		{"$sSS7cStringSSSPys4Int8VG_tcfC", true},
		{"_$s10ObjectiveC8ObjCBoolVMn", true},
		{"$sSaySiG", true},
		{"_$sScA15unownedExecutorScevgTq", true},
		{"_$s16DemangleFixtures15ObjCBridgeClassC7payloadAA5OuterV5InnerVvg", true},
		{"_$s16DemangleFixtures15ObjCBridgeClassC5label7payloadACSS_AA5OuterV5InnerVtcfC", true},
		{"_$s16DemangleFixtures15ObjCBridgeClassC12payloadValueSiyF", true},
		{"_$s16DemangleFixtures12DemoProtocolP", true},
		{"_$ss21_ObjectiveCBridgeableP016_forceBridgeFromA1C_6resulty01_A5CTypeQz_xSgztFZTq", true},
		{"_$s13lockdownmoded18LockdownModeServerC10setEnabled7enabled7options10completionySb_SDys11AnyHashableVypGSgys5Error_pSgctF", false},
		{"_$s13lockdownmoded18LockdownModeServerC19getEnabledInAccount11synchronize10completionySb_ySbctF", false},
		{"_$s13lockdownmoded18LockdownModeServerC24notifyRestrictionChanged_10completionySS_ys5Error_pSgctF", false},
		{"_$s13lockdownmoded18LockdownModeServerC14enableIfNeeded6reboot10completionySb_ySb_s5Error_pSgtctF", false},
		{"_$s13lockdownmoded18LockdownModeServerC15migrateIfNeeded10completionyys5Error_pSgc_tF", false},
		{"_$s13lockdownmoded18LockdownModeServerC14rebootIfNeeded10completionyys5Error_pSgc_tF", false},
		{"_$s13lockdownmoded18LockdownModeServerC28setManagedConfigurationState7enabled10completionySb_ys5Error_pSgctF", false},
		{"_$sypyc", false},
		{"_$syypc", false},
		{"_$sypSg", false},
		// Remaining symbols observed from lockdownmoded that pure Go still fails to demangle (35 symbols total).
		{"_$s8RawValueSYTl", false},
		{"_$sSY8rawValuexSg03RawB0Qz_tcfCTq", false},
		{"_$sSQ2eeoiySbx_xtFZTq", false},
		{"_$s15_ObjectiveCTypes01_A11CBridgeablePTl", false},
		{"_$sSH4hash4intoys6HasherVz_tFTq", false},
		{"_$sSH13_rawHashValue4seedS2i_tFTq", false},
		{"_$s10Foundation18_ErrorCodeProtocolP01_B4TypeAC_AA21_BridgedStoredNSErrorTn", false},
		{"_$s10_ErrorType10Foundation01_A12CodeProtocolPTl", false},
		{"_$s10Foundation21_BridgedStoredNSErrorPAA06CustomD0Tb", false},
		{"_$s10Foundation21_BridgedStoredNSErrorPAA26_ObjectiveCBridgeableErrorTb", false},
		{"_$s10Foundation21_BridgedStoredNSErrorP4CodeAC_AA06_ErrorE8ProtocolTn", false},
		{"_$s10Foundation21_BridgedStoredNSErrorP4CodeAC_SYTn", false},
		{"_$s10Foundation21_BridgedStoredNSErrorP4CodeAC_8RawValueSYs17FixedWidthIntegerTn", false},
		{"_$s4Code10Foundation21_BridgedStoredNSErrorPTl", false},
		{"_$s10Foundation26_ObjectiveCBridgeableErrorP15_bridgedNSErrorxSgSo0F0Ch_tcfCTq", false},
		{"_$ss5ErrorP9_userInfoyXlSgvgTq", false},
		{"_$ss5ErrorP19_getEmbeddedNSErroryXlSgyFTq", false},
		{"_$s10Foundation13CustomNSErrorP13errorUserInfoSDySSypGvgTq", false},
		{"_$ss12CaseIterableP8AllCasesAB_SlTn", false},
		{"_$s8AllCasess12CaseIterablePTl", false},
		{"_$sytIeAgHr_", false},
		{"_$sIeyBh_", false},
		{"_$sIeghH_", false},
		{"_$sIeAgH_", false},
		{"_$sXDXMT", false},
		{"_$sSgIegg_", false},
		{"_$sSbIegy_", false},
		{"_$sIegg_", false},
		{"_$sSo7NSErrorCSgIeyBy_", false},
		{"_$sSo7NSErrorCSgIeyByy_", false},
		{"_$sSgIegyg_", false},
		{"_$sIeyBy_", false},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.symbol, func(t *testing.T) {
			t.Parallel()
			want, err := darwin.Demangle(tc.symbol)
			if err != nil {
				t.Fatalf("darwin demangle failed: %v", err)
			}
			got, err := pure.Demangle(tc.symbol)
			if !tc.supported {
				if err != nil {
					t.Skipf("pure Go demangler does not yet support %q: %v", tc.symbol, err)
				}
				if got != want {
					t.Skipf("pure Go demangler output mismatch for %q: got %q want %q", tc.symbol, got, want)
				}
				// If we reach here the pure-Go engine unexpectedly matched; treat as supported regression.
				t.Fatalf("symbol %q now matches; flip supported=true and update the test", tc.symbol)
			}
			if err != nil {
				t.Fatalf("pure Go demangler does not yet support %q: %v", tc.symbol, err)
			}
			if got != want {
				t.Fatalf("demangle mismatch:\n got  %q\n want %q", got, want)
			}
		})
	}

	// TODO: add DemangleSimple parity once the simplified formatter matches libswiftDemangle output.
}

func BenchmarkDarwinDemangle(b *testing.B) {
	engine := newDarwinEngine()
	b.ReportAllocs()
	for n := 0; n < b.N; n++ {
		if _, err := engine.Demangle("_$s16DemangleFixtures7CounterC5valueSivg"); err != nil {
			b.Fatal(err)
		}
	}
}
