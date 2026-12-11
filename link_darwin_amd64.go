//go:build darwin && amd64

package passbolt

// #cgo LDFLAGS: -L${SRCDIR}/lib/darwin_amd64 -lpassbolt_ffi -framework Security -liconv -framework CoreFoundation -lSystem -lc -lm
import "C"
