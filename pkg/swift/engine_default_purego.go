//go:build !darwin || !cgo

package swift

func newEngine() (Engine, string) {
	return newPureGoEngine(), engineModePureGo
}
