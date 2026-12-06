package decrypt

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrMalformed reports input that is truncated or internally inconsistent.
	ErrMalformed = errors.New("malformed input")

	// ErrUnsupported reports well-formed input in a format this package does
	// not handle yet.
	ErrUnsupported = errors.New("unsupported format")

	// ErrWrongCredential reports a credential that does not unwrap the SINF
	// priv record: it belongs to another account, or the app is an Apple
	// Arcade app that needs the account's Arcade credential.
	ErrWrongCredential = errors.New("credential does not belong to the account that owns this app")

	// ErrVerification reports decrypted code that does not match the
	// pre-encryption hashes in the binary's code signature. Nothing is written.
	ErrVerification = errors.New("decrypted code does not match the code signature")

	// ErrIncomplete reports an IPA in which some slices would stay encrypted.
	// The error is an *IncompleteError listing them.
	ErrIncomplete = errors.New("some binaries would stay encrypted")
)

// Leftover is an encrypted Mach-O slice that IPA cannot decrypt and would copy
// with its cryptid unchanged.
type Leftover struct {
	Member     string // archive member name
	CPU        string // for example "arm64", "arm64_32", "x86_64"
	CPUSubtype uint32
	Reason     string
}

func (l Leftover) String() string {
	return fmt.Sprintf("%s (%s): %s", l.Member, l.CPU, l.Reason)
}

// IncompleteError lists every slice that would stay encrypted. It matches
// ErrIncomplete with errors.Is.
type IncompleteError struct {
	Leftovers []Leftover
}

func (e *IncompleteError) Error() string {
	var message strings.Builder

	fmt.Fprintf(&message, "%s: %d slice(s)", ErrIncomplete, len(e.Leftovers))

	for _, leftover := range e.Leftovers {
		message.WriteString("\n  " + leftover.String())
	}

	return message.String()
}

func (e *IncompleteError) Unwrap() error {
	return ErrIncomplete
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

func unsupported(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUnsupported, fmt.Sprintf(format, args...))
}

func verificationFailed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrVerification, fmt.Sprintf(format, args...))
}
