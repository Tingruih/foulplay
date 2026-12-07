# Top-level build for the foulplay CLI.
#
# There are two layers, and they are deliberately separate because only the
# first needs Xcode's iPhoneOS SDK + ldid:
#
#   1. device  (internal/fairplay/retrieve "make all"): build + sign the
#              arm64/arm64e FairPlay helpers into retrieve/build/
#              (convert.ios, inject.dylib).
#   2. build   (go build): compile the Go CLI, baking those signed helpers in
#              via go:embed (retrieve/embed.go reads build/ and inject/tweak.plist
#              directly); it never runs the C build.
#
# Usage:
#   make            full chain: device helpers first, then the CLI (needs iOS SDK)
#   make device     layer 1 only (= retrieve/ "make all")
#   make build      layer 2 only: recompile the Go CLI, reusing the helpers
#                   already in retrieve/build/ (fast path for Go-only changes)
#   make clean      remove the CLI binary and the device build/ outputs
#
# .NOTPARALLEL keeps `all` ordered (device before build) even under `make -j`.

BINARY       := foulplay
RETRIEVE_DIR := internal/fairplay/retrieve

.NOTPARALLEL:
.PHONY: all device build clean

all: device build

# Layer 1: device-side C helpers, signed into retrieve/build/ (go:embed src).
device:
	$(MAKE) -C $(RETRIEVE_DIR) all

# Layer 2: the Go CLI. Kept independent of `device` so this alone is the Go-only
# fast path; `all` sequences device before it so go:embed bakes in fresh copies.
build:
	go build -o $(BINARY) .

clean:
	rm -f $(BINARY)
	$(MAKE) -C $(RETRIEVE_DIR) clean
