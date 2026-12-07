package decrypt

import (
	"errors"
	"fmt"
)

// This file is the only place that decides whether an encrypted slice can be
// decrypted. plan asks it before any output is written and decryptInPlace asks
// it again while decrypting, so the two can never disagree about a slice.
//
// A decision is one of three outcomes:
//
//   - skip:    the slice is not encrypted (cryptid 0); nothing to do.
//   - decrypt: the slice is encrypted and every precondition holds.
//   - leave:   the slice is encrypted but cannot be decrypted; it is copied
//     as is and reported as a Leftover with a reason.
//
// Input that contradicts itself (an encrypted region outside its slice, a
// cryptid inside the region it encrypts) is an error, not a leftover: the file
// is broken and nothing about it can be trusted.
//
// Format-level checks (SUPF/SUPP tags and versions, SINF priv-record length)
// live with their parsers in records.go and sinf.go and always fail the run.

type outcome int

const (
	outcomeSkip outcome = iota
	outcomeDecrypt
	outcomeLeave
)

// decision is the verdict for one slice. reason is set only for outcomeLeave.
type decision struct {
	outcome outcome
	reason  string
}

// Reasons reported in Leftover.Reason. reasonEncryption is a format string.
const (
	reasonCPU        = "CPU type not supported"
	reasonNoRecords  = "no SUPF or SUPP in SC_Info"
	reasonUnreadable = "cannot read Mach-O headers"
	reasonEncryption = "unsupported encryption (cryptid %d, size %d)"
)

// supportedCPU reports whether FairPlay page decryption is implemented for a
// CPU type. arm64, arm64_32 and arm share one page-key scheme and differ only
// in the Mach-O header and the SUPF lookup.
//
// arm64e has CPU type arm64 (subtype 2) and is decrypted the same way. No
// arm64e App Store sample has been seen yet; the code-signature check catches
// a wrong guess whenever the slice carries pre-encryption hashes.
func supportedCPU(cpuType uint32) bool {
	switch cpuType {
	case cpuTypeARM64, cpuTypeARM64_32, cpuTypeARM:
		return true
	default:
		return false
	}
}

// supportedEncryption reports whether the slice's encryption fields describe
// the one scheme this package implements: cryptid 1 over whole 4 KiB pages.
func supportedEncryption(slice Slice) bool {
	return slice.CryptID == 1 && slice.CryptSize > 0 && slice.CryptSize%pageSize == 0
}

// classifySlice decides what to do with one slice. hasRecords tells whether
// the binary has a SUPF or SUPP file in SC_Info.
func classifySlice(slice Slice, hasRecords bool) (decision, error) {
	switch {
	case !slice.Encrypted():
		return decision{outcome: outcomeSkip}, nil
	case !supportedCPU(slice.CPUType):
		return leave(reasonCPU), nil
	case !hasRecords:
		return leave(reasonNoRecords), nil
	case !supportedEncryption(slice):
		return leave(fmt.Sprintf(reasonEncryption, slice.CryptID, slice.CryptSize)), nil
	}

	if err := checkRegion(slice); err != nil {
		return decision{}, err
	}

	return decision{outcome: outcomeDecrypt}, nil
}

func leave(reason string) decision {
	return decision{outcome: outcomeLeave, reason: reason}
}

// checkRegion validates the encrypted region of a slice that is about to be
// decrypted. Page keys and SUPP lookups use the absolute file page, so the
// region must start on a page boundary of the file, not just of the slice.
func checkRegion(slice Slice) error {
	switch {
	case slice.CryptOff+slice.CryptSize > slice.Size:
		return malformed("%s encrypted region exceeds its slice", slice.CPU())
	case (slice.Offset+slice.CryptOff)%pageSize != 0:
		return malformed("%s encrypted region is not page-aligned", slice.CPU())
	case slice.CryptIDOffset >= slice.Offset+slice.CryptOff:
		return malformed("%s cryptid lies inside its encrypted region", slice.CPU())
	}

	return nil
}

// classifyUnreadable decides what a member whose Mach-O headers could not be
// read means for the run. It returns a Leftover, nil for a member that is not
// a binary at all, or an error that must fail the run.
//
//   - A member SC_Info has records for is a FairPlay binary, so any failure
//     to read it fails the run.
//   - Anything without a Mach-O magic is not a binary and is copied as is.
//   - A Mach-O this package cannot parse might be encrypted. It is reported
//     as a leftover instead of being copied silently, so the default refusal
//     to write an IPA with encrypted slices still holds.
//   - I/O and decompression errors fail the run.
func classifyUnreadable(member string, err error, hasRecords bool) (*Leftover, error) {
	switch {
	case hasRecords:
		return nil, fmt.Errorf("%s: %w", member, err)
	case errors.Is(err, errNotMachO):
		return nil, nil
	case errors.Is(err, ErrMalformed), errors.Is(err, ErrUnsupported):
		return &Leftover{Member: member, CPU: "unknown", Reason: fmt.Sprintf("%s: %v", reasonUnreadable, err)}, nil
	default:
		return nil, fmt.Errorf("%s: %w", member, err)
	}
}
