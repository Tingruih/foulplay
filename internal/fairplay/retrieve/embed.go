// Package retrieve embeds the signed device-side FairPlay retrieval binaries so
// the Go CLI can ship them to the device over its own ssh connection, without
// needing Xcode, make, scp or ldid at runtime.
//
// The embedded files are the Makefile's signed outputs, read straight from
// build/ and inject/. `go build` fails here if build/convert.ios or
// build/inject.dylib are missing, which is the intended precondition: build the
// inner C layer first (make all), then the outer Go layer (go build). People
// who do not build from source download a release binary instead.
//
// This directory holds no .c files (the C version table lives in version/), so
// it stays a pure non-cgo Go package: it only imports "embed".
package retrieve

import _ "embed"

// Convert is convert.ios: an arm64 Mach-O that turns a plaintext keybag plus a
// SINF into the 16-byte credential (DESIGN.md section 4). It runs on the device;
// its usage is "convert.ios KEYBAG_PLAINTEXT SINF [OUT]".
//
//go:embed build/convert.ios
var Convert []byte

// InjectDylib is inject.dylib: a fat (arm64e+arm64) dylib injected into
// fairplayd that steals and unmasks the keybag, writing the plaintext keybag to
// /tmp/fp_keybag_plain.bin (DESIGN.md section 3). It refuses to arm on any
// fairplayd build whose LC_UUID is not in its version table.
//
//go:embed build/inject.dylib
var InjectDylib []byte

// TweakPlist is the TweakInject filter that limits injection to fairplayd.
//
//go:embed inject/tweak.plist
var TweakPlist []byte
