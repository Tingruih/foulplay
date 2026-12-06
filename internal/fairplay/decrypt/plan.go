package decrypt

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

const scInfo = "/SC_Info/"

// recordSuffixes lists the record-file kinds in order of preference. SUPF
// comes first because it is what fairplay-decrypt (the reference
// implementation) uses; SUPP is the fallback.
var recordSuffixes = []string{".v5.supf", ".supf", ".v4.supp", ".supp"}

// Target is one binary to decrypt together with the SC_Info files that
// decrypt it. All paths are archive member names.
type Target struct {
	Binary  string
	SINF    string
	Records string // SUPF or SUPP
}

type plannedTarget struct {
	Target

	records RecordFile
}

type archive struct {
	files map[string]*zip.File
	names []string // sorted
}

func newArchive(reader *zip.Reader) (*archive, error) {
	a := &archive{files: make(map[string]*zip.File, len(reader.File))}

	for _, file := range reader.File {
		if _, exists := a.files[file.Name]; exists {
			return nil, malformed("input ZIP has duplicate member names")
		}

		a.files[file.Name] = file
		a.names = append(a.names, file.Name)
	}

	sort.Strings(a.names)

	return a, nil
}

func (a *archive) has(name string) bool {
	_, ok := a.files[name]

	return ok
}

func (a *archive) read(name string) ([]byte, error) {
	file, ok := a.files[name]
	if !ok {
		return nil, malformed("missing archive member %q", name)
	}

	member, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", name, err)
	}
	defer member.Close()

	data, err := io.ReadAll(member)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", name, err)
	}

	return data, nil
}

// slices reads only the Mach-O headers of a member: a few kilobytes for a
// thin binary, and for a FAT binary the stream up to its last slice header.
// It returns errNotMachO for anything else.
func (a *archive) slices(name string) ([]Slice, error) {
	file := a.files[name]

	member, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", name, err)
	}
	defer member.Close()

	prefix := make([]byte, 4)
	if _, err := io.ReadFull(member, prefix); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, errNotMachO
		}

		return nil, fmt.Errorf("read %q: %w", name, err)
	}

	if !isMachOMagic(prefix) {
		return nil, errNotMachO
	}

	source := &streamSource{r: io.MultiReader(strings.NewReader(string(prefix)), member)}

	return readSlices(source, int64(file.UncompressedSize64)) //nolint:gosec // Sizes above 2^63 fail the bounds checks.
}

// plan scans the archive once, reading Mach-O headers only, and returns the
// binaries to decrypt and every encrypted slice that would be left behind.
//
// Pairing follows decrypt.py: one record file per binary (see recordSuffixes),
// a ".v5.supf"/".v4.supp" binary prefers "<name>.v4.sinf" over
// "<name>.sinf", and a binary without its own SINF uses the SINF of the
// nearest enclosing .app.
func plan(a *archive) ([]plannedTarget, []Leftover, error) {
	recordPaths, err := recordFiles(a)
	if err != nil {
		return nil, nil, err
	}

	var (
		targets   []plannedTarget
		leftovers []Leftover
	)

	for _, name := range a.names {
		if strings.HasSuffix(name, "/") {
			continue
		}

		recordPath, hasRecords := recordPaths[name]

		slices, err := a.slices(name)
		if err != nil {
			if hasRecords {
				return nil, nil, fmt.Errorf("%s: %w", name, err)
			}

			continue // not a FairPlay binary
		}

		decrypt := false

		for _, slice := range slices {
			if !slice.Encrypted() {
				continue
			}

			reason, err := leftoverReason(slice, hasRecords)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", name, err)
			}

			if reason == "" {
				decrypt = true

				continue
			}

			leftovers = append(leftovers, Leftover{Member: name, CPU: slice.CPU(), CPUSubtype: slice.CPUSubtype, Reason: reason})
		}

		if !decrypt {
			continue
		}

		target, err := planTarget(a, name, recordPath, slices)
		if err != nil {
			return nil, nil, err
		}

		targets = append(targets, target)
	}

	return targets, leftovers, nil
}

// leftoverReason returns why an encrypted slice cannot be decrypted, or ""
// when it can.
func leftoverReason(slice Slice, hasRecords bool) (string, error) {
	switch {
	case !slice.decryptable():
		return "CPU type not supported", nil
	case !hasRecords:
		return "no SUPF or SUPP in SC_Info", nil
	}

	err := slice.checkEncryption()
	if errors.Is(err, ErrUnsupported) {
		return fmt.Sprintf("unsupported encryption (cryptid %d, size %d)", slice.CryptID, slice.CryptSize), nil
	}

	return "", err
}

// planTarget resolves the SINF and checks that the record file covers every
// slice that will be decrypted, so a bad SC_Info fails before any output.
func planTarget(a *archive, binaryPath, recordPath string, slices []Slice) (plannedTarget, error) {
	raw, err := a.read(recordPath)
	if err != nil {
		return plannedTarget{}, err
	}

	records, err := ParseRecordFile(recordPath, raw)
	if err != nil {
		return plannedTarget{}, fmt.Errorf("%s: %w", recordPath, err)
	}

	for _, slice := range slices {
		if slice.Encrypted() && slice.decryptable() {
			if _, err := records.sliceRecords(slice); err != nil {
				return plannedTarget{}, fmt.Errorf("%s: %w", recordPath, err)
			}
		}
	}

	sinfPath, err := sinfFor(a, binaryPath, recordPath)
	if err != nil {
		return plannedTarget{}, err
	}

	return plannedTarget{
		Target:  Target{Binary: binaryPath, SINF: sinfPath, Records: recordPath},
		records: records,
	}, nil
}

// recordFiles maps every binary that has a SUPF or SUPP to its preferred one.
func recordFiles(a *archive) (map[string]string, error) {
	type choice struct {
		path string
		rank int
	}

	best := map[string]choice{}

	for _, name := range a.names {
		for rank, suffix := range recordSuffixes {
			if !strings.HasSuffix(name, suffix) {
				continue
			}

			cut := strings.LastIndex(name, scInfo)
			if cut < 0 {
				return nil, malformed("%s outside SC_Info: %s", suffix, name)
			}

			binaryPath := name[:cut] + "/" + strings.TrimSuffix(name[cut+len(scInfo):], suffix)
			if current, ok := best[binaryPath]; !ok || rank < current.rank {
				best[binaryPath] = choice{path: name, rank: rank}
			}

			break // ".v5.supf" also ends in ".supf"
		}
	}

	paths := make(map[string]string, len(best))

	for binaryPath, c := range best {
		if !a.has(binaryPath) {
			return nil, malformed("%s has no matching binary", c.path)
		}

		paths[binaryPath] = c.path
	}

	return paths, nil
}

func sinfFor(a *archive, binaryPath, recordPath string) (string, error) {
	cut := strings.LastIndex(binaryPath, "/")
	bundle, stem := binaryPath[:cut], binaryPath[cut+1:]

	candidates := []string{bundle + scInfo + stem + ".sinf"}
	if strings.HasSuffix(recordPath, ".v5.supf") || strings.HasSuffix(recordPath, ".v4.supp") {
		candidates = append([]string{bundle + scInfo + stem + ".v4.sinf"}, candidates...)
	}

	for _, candidate := range candidates {
		if a.has(candidate) {
			return candidate, nil
		}
	}

	if fallback, ok := enclosingAppSINF(a.names, bundle); ok {
		return fallback, nil
	}

	return "", malformed("no SINF for %s", binaryPath)
}

// enclosingAppSINF returns the SINF of the innermost .app that contains bundle.
func enclosingAppSINF(sortedNames []string, bundle string) (string, bool) {
	parts := strings.Split(bundle, "/")

	for i := len(parts); i > 0; i-- {
		prefix := strings.Join(parts[:i], "/")
		if !strings.HasSuffix(prefix, ".app") {
			continue
		}

		dir := prefix + scInfo
		depth := strings.Count(dir, "/")

		var sinfs []string

		for _, name := range sortedNames {
			if strings.HasPrefix(name, dir) && strings.HasSuffix(name, ".sinf") && strings.Count(name, "/") == depth {
				sinfs = append(sinfs, name)
			}
		}

		if len(sinfs) == 0 {
			continue
		}

		stem := pathStem(prefix)

		for _, suffix := range []string{".sinf", ".v4.sinf"} {
			for _, name := range sinfs {
				if name == dir+stem+suffix {
					return name, true
				}
			}
		}

		for _, name := range sinfs {
			if !strings.HasSuffix(name, ".v4.sinf") {
				return name, true
			}
		}

		return sinfs[0], true
	}

	return "", false
}

// pathStem matches Python's PurePosixPath(p).stem.
func pathStem(p string) string {
	base := path.Base(p)
	if i := strings.LastIndex(base, "."); i > 0 {
		return base[:i]
	}

	return base
}
