package decrypt

import (
	"archive/zip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const zip64ExtraID = 0x0001

// Progress reports one decrypted binary.
type Progress struct {
	Index    int // 1-based
	Total    int
	Binary   string
	Pages    int
	Verified bool // see BinaryResult.Verified
}

// IPAOptions configures IPA.
type IPAOptions struct {
	// Context cancels the run between binaries; nil means no cancellation.
	Context context.Context //nolint:containedctx // An options struct is the natural place here.
	// Credential unwraps the work key of every SINF in the archive.
	Credential Credential
	// Progress is optional and called after each binary is decrypted.
	Progress func(Progress)
}

// IPAResult summarises a successful IPA call.
type IPAResult struct {
	Targets []Target
	Pages   int
	// Unverified lists decrypted binaries whose code signature has no
	// pre-encryption hashes, so their plaintext could not be checked.
	Unverified []string
}

// IPA writes a copy of the archive at inputPath to outputPath with every
// encrypted binary decrypted. Other members are copied without recompression.
//
// An existing outputPath is overwritten. The archive is built in a temporary
// file next to it and renamed into place only after every binary decrypted and
// verified, so a failure leaves any existing output untouched. An archive in
// which any encrypted slice cannot be decrypted fails with an *IncompleteError
// before anything is written.
//
// Each binary is decompressed in full exactly once: planning reads only
// Mach-O headers.
func IPA(inputPath, outputPath string, options IPAOptions) (IPAResult, error) {
	if options.Context == nil {
		options.Context = context.Background()
	}

	if err := checkInput(inputPath); err != nil {
		return IPAResult{}, err
	}

	reader, err := zip.OpenReader(inputPath)
	if err != nil {
		return IPAResult{}, fmt.Errorf("open %s: %w", inputPath, err)
	}
	defer reader.Close()

	source, err := newArchive(&reader.Reader)
	if err != nil {
		return IPAResult{}, err
	}

	targets, leftovers, err := plan(source)
	if err != nil {
		return IPAResult{}, err
	}

	if len(leftovers) > 0 {
		return IPAResult{}, &IncompleteError{Leftovers: leftovers}
	}

	if len(targets) == 0 {
		return IPAResult{}, unsupported("no encrypted binaries with a SINF and SUPF/SUPP")
	}

	workKeys, err := resolveWorkKeys(source, targets, options.Credential)
	if err != nil {
		return IPAResult{}, err
	}

	var result IPAResult
	for _, target := range targets {
		result.Targets = append(result.Targets, target.Target)
	}

	if err := writeDecrypted(&reader.Reader, source, targets, workKeys, outputPath, options, &result); err != nil {
		return IPAResult{}, err
	}

	return result, nil
}

func checkInput(inputPath string) error {
	info, err := os.Stat(inputPath)
	if err != nil {
		return fmt.Errorf("input IPA: %w", err)
	}

	if !info.Mode().IsRegular() {
		return fmt.Errorf("input IPA %s is not a regular file", inputPath)
	}

	return nil
}

// resolveWorkKeys unwraps the work key of each distinct SINF, all before any
// decryption starts.
func resolveWorkKeys(source *archive, targets []plannedTarget, credential Credential) (map[string][16]byte, error) {
	keys := map[string][16]byte{}

	for _, target := range targets {
		if _, done := keys[target.SINF]; done {
			continue
		}

		raw, err := source.read(target.SINF)
		if err != nil {
			return nil, err
		}

		sinf, err := ParseSINF(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", target.SINF, err)
		}

		key, err := WorkKey(credential, sinf)
		if errors.Is(err, ErrWrongCredential) && sinf.IsArcade() {
			return nil, fmt.Errorf("%s: %w (this is an Apple Arcade app; it needs the account's Arcade credential)", target.SINF, err)
		}

		if err != nil {
			return nil, fmt.Errorf("%s: %w", target.SINF, err)
		}

		keys[target.SINF] = key
	}

	return keys, nil
}

func writeDecrypted(reader *zip.Reader, source *archive, targets []plannedTarget, workKeys map[string][16]byte, outputPath string, options IPAOptions, result *IPAResult) error {
	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	temp, err := os.CreateTemp(dir, ".foulplay-decrypt-*.ipa")
	if err != nil {
		return fmt.Errorf("create temporary output: %w", err)
	}

	defer func() {
		_ = temp.Close()
		_ = os.Remove(temp.Name()) // after os.Rename the temp is gone; this is a no-op
	}()

	// os.CreateTemp made the file 0600, which the renamed output would keep.
	if err := temp.Chmod(0o644); err != nil {
		return fmt.Errorf("set temporary output permissions: %w", err)
	}

	byBinary := make(map[string]plannedTarget, len(targets))
	for _, target := range targets {
		byBinary[target.Binary] = target
	}

	writer := zip.NewWriter(temp)
	done := 0

	for _, file := range reader.File {
		if err := options.Context.Err(); err != nil {
			return fmt.Errorf("decrypt cancelled: %w", err)
		}

		target, ok := byBinary[file.Name]
		if !ok {
			if err := writer.Copy(file); err != nil {
				return fmt.Errorf("copy %q: %w", file.Name, err)
			}

			continue
		}

		binaryResult, err := writeTarget(writer, file, source, target, workKeys[target.SINF])
		if err != nil {
			return fmt.Errorf("%s: %w", target.Binary, err)
		}

		done++
		result.Pages += binaryResult.Pages

		if !binaryResult.Verified {
			result.Unverified = append(result.Unverified, target.Binary)
		}

		if options.Progress != nil {
			options.Progress(Progress{Index: done, Total: len(targets), Binary: target.Binary, Pages: binaryResult.Pages, Verified: binaryResult.Verified})
		}
	}

	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish output archive: %w", err)
	}

	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary output: %w", err)
	}

	// Rename replaces any existing output atomically; the original is only
	// touched once decryption has fully succeeded.
	if err := os.Rename(temp.Name(), outputPath); err != nil {
		return fmt.Errorf("publish output: %w", err)
	}

	return nil
}

func writeTarget(writer *zip.Writer, file *zip.File, source *archive, target plannedTarget, workKey [16]byte) (BinaryResult, error) {
	data, err := source.read(target.Binary)
	if err != nil {
		return BinaryResult{}, err
	}

	result, err := decryptInPlace(data, target.records, workKey)
	if err != nil {
		return BinaryResult{}, err
	}

	member, err := writer.CreateHeader(decryptedHeader(file))
	if err != nil {
		return BinaryResult{}, fmt.Errorf("create member: %w", err)
	}

	if _, err := member.Write(data); err != nil {
		return BinaryResult{}, fmt.Errorf("write member: %w", err)
	}

	return result, nil
}

// decryptedHeader keeps the original member's name, method, timestamp,
// permissions and extra fields, but lets the writer recompute sizes and CRC.
func decryptedHeader(file *zip.File) *zip.FileHeader {
	return &zip.FileHeader{
		Name:           file.Name,
		Comment:        file.Comment,
		Method:         file.Method,
		CreatorVersion: file.CreatorVersion,
		ExternalAttrs:  file.ExternalAttrs,
		Extra:          extraWithout(file.Extra, zip64ExtraID),
		// Leaving Modified zero makes the writer reuse the original MS-DOS
		// timestamp verbatim instead of adding its own timestamp extra field.
		ModifiedTime: file.ModifiedTime, //nolint:staticcheck // See above.
		ModifiedDate: file.ModifiedDate, //nolint:staticcheck // See above.
	}
}

// extraWithout drops extra-field blocks with the given ID. A stale zip64
// block would otherwise describe the encrypted member's sizes.
func extraWithout(extra []byte, id uint16) []byte {
	var out []byte

	for len(extra) >= 4 {
		size := int(binary.LittleEndian.Uint16(extra[2:]))
		if 4+size > len(extra) {
			break
		}

		if binary.LittleEndian.Uint16(extra) != id {
			out = append(out, extra[:4+size]...)
		}

		extra = extra[4+size:]
	}

	return out
}
