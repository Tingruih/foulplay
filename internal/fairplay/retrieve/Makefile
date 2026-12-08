# internal/fairplay/retrieve — build the FairPlay credential retriever.
#
#   make convert    -> build/convert.ios    (arm64,  signed) : plaintext keybag + SINF -> credential
#   make inject     -> build/inject.dylib   (arm64e+arm64 fat, signed) : steal + unmask keybag inside fairplayd
#   make all        -> convert inject
#
# Installing on the device is not done here: `foulplay retrieve` embeds these
# outputs (via the top-level Makefile's go build), installs the helper with
# per-step error reporting, and removes it again when it finishes.
#
# Device builds need Xcode's iPhoneOS SDK and `ldid`.
# NEVER reboot the device to clear caches (see repo CLAUDE.md): trigger a fresh
# decrypt with a not-yet-decrypted App Store app instead.
.DELETE_ON_ERROR:

BUILD      := build
IOS_CC     := xcrun --sdk iphoneos clang
LDID       := ldid

# convert: arm64 (DESIGN section 6); the white-box relies on defined wrap-around
# and intentional bit tricks, hence -fwrapv and the parenthesis warnings off.
CONVERT_ARCH  := -arch arm64
CONVERT_FLAGS := $(CONVERT_ARCH) -miphoneos-version-min=12.0 -O2 -std=c11 -Wall -Wextra \
                 -fwrapv -fno-strict-aliasing -Wno-bitwise-op-parentheses -Wno-shift-op-parentheses \
                 -DFP_WITH_TABLES=1 -Iconvert
CONVERT_SRC   := convert/convert.c convert/sinf.c convert/license.c convert/driver.c convert/derive.c \
                 convert/selector_native.c convert/core4_native.c convert/core4_aes.c \
                 convert/core4_digest.c convert/core4_finish.c convert/core4_contexts.c \
                 convert/tables.S version/version.c
CONVERT_HDR   := version/version.h convert/sinf.h convert/license.h convert/driver.h convert/derive.h \
                 convert/core4_native.h convert/selector_native.h

# inject: injected into fairplayd.
# Built fat (arm64e + arm64) so the dylib can load into either an arm64e
# fairplayd (A12/A13, e.g. iPad11,3) or an arm64 one (A10, e.g. iPad7); dyld
# picks the matching slice. The injector still refuses any build whose LC_UUID
# is not in version/version.c, so a fat binary on an unknown device aborts safely.
INJECT_ARCH  := -arch arm64e -arch arm64
INJECT_FLAGS := $(INJECT_ARCH) -miphoneos-version-min=14.0 -O2 -std=c11 -Wall -Wextra \
                -fwrapv -fno-strict-aliasing
INJECT_SRC   := inject/inject.c inject/mask.c version/version.c
INJECT_HDR   := version/version.h inject/mask.h

.PHONY: all convert inject clean
all: convert inject

$(BUILD):
	mkdir -p "$@"

convert: $(BUILD)/convert.ios
$(BUILD)/convert.ios: Makefile $(CONVERT_SRC) $(CONVERT_HDR) convert/convert.entitlements.plist \
                      convert/static-key-table.bin convert/core4-word-table.bin convert/core4_tables.inc | $(BUILD)
	$(IOS_CC) $(CONVERT_FLAGS) $(CONVERT_SRC) -framework CoreFoundation -framework IOKit -o "$@"
	$(LDID) -Sconvert/convert.entitlements.plist "$@"

inject: $(BUILD)/inject.dylib
$(BUILD)/inject.dylib: Makefile $(INJECT_SRC) $(INJECT_HDR) inject/inject.entitlements.plist | $(BUILD)
	$(IOS_CC) $(INJECT_FLAGS) -dynamiclib $(INJECT_SRC) -o "$@"
	$(LDID) -Sinject/inject.entitlements.plist "$@"

clean:
	rm -rf "$(BUILD)"
