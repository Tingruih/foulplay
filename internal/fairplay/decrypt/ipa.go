package decrypt

import (
	"archive/zip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const zip64ExtraID = 0x0001

// CredentialFunc returns the credential for one SINF. It is called once per
// distinct SINF before any output is written; sinf.User and sinf.IsArcade
// tell a keyring lookup which credential to return.
type CredentialFunc func(sinfPath string, sinf *SINF) (Credential, error)

// StaticCredential returns a CredentialFunc that always yields credential.
func StaticCredential(credential Credential) CredentialFunc {
	return func(string, *SINF) (Credential, error) {
		return credential, nil
	}
}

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
	// Credential is required.
	Credential CredentialFunc
	// Progress is optional and called after each binary is decrypted.
	Progress func(Progress)
	// AllowEncryptedLeftovers writes the output even when some slices cannot
	// be decrypted; they are returned in IPAResult.Leftovers. By default IPA
	// fails with an *IncompleteError before writing anything.
	AllowEncryptedLeftovers bool
}

// IPAResult summarises a successful IPA call.
type IPAResult struct {
	Targets []Target
	Pages   int
	// Unverified lists decrypted binaries whose code signature has no
	// pre-encryption hashes, so their plaintext could not be checked.
	Unverified []string
	Leftovers  []Leftover // only with AllowEncryptedLeftovers
}

// IPA writes a copy of the archive at inputPath to outputPath with every
// encrypted binary decrypted. Other members are copied without recompression.
//
// outputPath must not exist and is never overwritten. The archive is built in
// a temporary file next to it and linked into place only after every binary
// decrypted and verified, so a failure leaves no output behind.
//
// Each binary is decompressed in full exactly once: planning reads only
// Mach-O headers.
func IPA(inputPath, outputPath string, options IPAOptions) (IPAResult, error) {
	if options.Credential == nil {
		return IPAResult{}, errors.New("no credential source")
	}

	if options.Context == nil {
		options.Context = context.Background()
	}

	if err := checkPaths(inputPath, outputPath); err != nil {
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

	if len(leftovers) > 0 && !options.AllowEncryptedLeftovers {
		return IPAResult{}, &IncompleteError{Leftovers: leftovers}
	}

	if len(targets) == 0 {
		return IPAResult{}, unsupported("no encrypted binaries with a SINF and SUPF/SUPP")
	}

	workKeys, err := resolveWorkKeys(source, targets, options.Credential)
	if err != nil {
		return IPAResult{}, err
	}

	result := IPAResult{Leftovers: leftovers}
	for _, target := range targets {
		result.Targets = append(result.Targets, target.Target)
	}

	if err := writeDecrypted(&reader.Reader, source, targets, workKeys, outputPath, options, &result); err != nil {
		return IPAResult{}, err
	}

	return result, nil
}

func checkPaths(inputPath, outputPath string) error {
	info, err := os.Stat(inputPath)
	if err != nil {
		return fmt.Errorf("input IPA: %w", err)
	}

	if !info.Mode().IsRegular() {
		return fmt.Errorf("input IPA %s is not a regular file", inputPath)
	}

	if _, err := os.Lstat(outputPath); err == nil {
		return fmt.Errorf("output %s already exists; refusing to overwrite it", outputPath)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("output: %w", err)
	}

	return nil
}

// resolveWorkKeys asks for the credential of each distinct SINF and unwraps
// its work key, all before any decryption starts.
func resolveWorkKeys(source *archive, targets []plannedTarget, lookup CredentialFunc) (map[string][16]byte, error) {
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

		credential, err := lookup(target.SINF, sinf)
		if err != nil {
			return nil, fmt.Errorf("credential for %s: %w", target.SINF, err)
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
		_ = os.Remove(temp.Name()) // after os.Link this only drops the temporary name
	}()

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

	// A hard link, unlike rename, fails instead of replacing a file that
	// appeared at outputPath in the meantime.
	if err := os.Link(temp.Name(), outputPath); err != nil {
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
