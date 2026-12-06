package decrypt

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
)

const (
	pageSize = 4096

	cpuTypeX86      = 0x00000007
	cpuTypeARM      = 0x0000000C
	cpuTypeX86_64   = 0x01000007
	cpuTypeARM64    = 0x0100000C
	cpuTypeARM64_32 = 0x0200000C

	lcCodeSignature    = 0x1D
	lcEncryptionInfo   = 0x21
	lcEncryptionInfo64 = 0x2C

	magicFat32   = 0xCAFEBABE // big-endian
	magicFat64   = 0xCAFEBABF // big-endian
	magicMachO32 = 0xFEEDFACE // little-endian
	magicMachO64 = 0xFEEDFACF // little-endian

	fatHeaderSize    = 8
	fat32EntrySize   = 20
	fat64EntrySize   = 32
	machHeader32Size = 28
	machHeader64Size = 32
	maxFatArchs      = 16
	maxLoadCommands  = 1000
)

// errNotMachO marks data that is not a Mach-O file. Java class files share
// the FAT magic and are caught by the architecture-count check.
var errNotMachO = fmt.Errorf("%w: not a Mach-O file", ErrUnsupported)

// Slice is one architecture of a Mach-O file with the fields of its
// encryption and code-signature load commands.
type Slice struct {
	Offset     int // file offset of the slice's Mach-O header
	Size       int
	CPUType    uint32
	CPUSubtype uint32

	// From LC_ENCRYPTION_INFO or LC_ENCRYPTION_INFO_64. CryptID is 0 when
	// the slice is not encrypted or has no such command.
	CryptOff      int // relative to Offset
	CryptSize     int
	CryptID       uint32
	CryptIDOffset int // absolute file offset of the cryptid field

	// From LC_CODE_SIGNATURE, relative to Offset. CodeSignatureSize is 0
	// when the slice is not signed.
	CodeSignatureOff  int
	CodeSignatureSize int
}

// Encrypted reports whether the slice still has a non-zero cryptid.
func (s Slice) Encrypted() bool {
	return s.CryptID != 0
}

// Pages returns the number of encrypted pages.
func (s Slice) Pages() int {
	return s.CryptSize / pageSize
}

// CPU returns a readable name for the slice's CPU type.
func (s Slice) CPU() string {
	return cpuName(s.CPUType)
}

// firstPage is the absolute file page index of the first encrypted page; it
// feeds the page-key derivation and indexes SUPP tables.
func (s Slice) firstPage() int {
	return (s.Offset + s.CryptOff) / pageSize
}

// decryptable reports whether FairPlay page decryption is implemented for the
// slice's CPU type. All three share the same page-key scheme.
func (s Slice) decryptable() bool {
	switch s.CPUType {
	case cpuTypeARM64, cpuTypeARM64_32, cpuTypeARM:
		return true
	default:
		return false
	}
}

// checkEncryption validates the encrypted region of an encrypted slice.
func (s Slice) checkEncryption() error {
	if s.CryptID != 1 || s.CryptSize == 0 || s.CryptSize%pageSize != 0 {
		return unsupported("unsupported cryptid/size: %d, %d", s.CryptID, s.CryptSize)
	}

	if s.CryptOff+s.CryptSize > s.Size || s.CryptIDOffset >= s.Offset+s.CryptOff {
		return malformed("invalid encrypted region bounds")
	}

	return nil
}

// MachOSlices parses every slice of a thin or FAT Mach-O file in memory.
func MachOSlices(data []byte) ([]Slice, error) {
	return readSlices(bytesSource(data), int64(len(data)))
}

func isMachOMagic(prefix []byte) bool {
	if len(prefix) < 4 {
		return false
	}

	switch binary.BigEndian.Uint32(prefix) {
	case magicFat32, magicFat64:
		return true
	}

	switch binary.LittleEndian.Uint32(prefix) {
	case magicMachO32, magicMachO64:
		return true
	}

	return false
}

// headerSource hands out byte ranges of a Mach-O file. Offsets never
// decrease between calls, so a forward-only zip stream can implement it
// without holding the parts it skips.
type headerSource interface {
	read(offset int64, n int) ([]byte, error)
}

type bytesSource []byte

func (b bytesSource) read(offset int64, n int) ([]byte, error) {
	if offset < 0 || offset+int64(n) > int64(len(b)) {
		return nil, malformed("truncated Mach-O")
	}

	return b[offset : offset+int64(n)], nil
}

type streamSource struct {
	r   io.Reader
	pos int64
}

func (s *streamSource) read(offset int64, n int) ([]byte, error) {
	if offset < s.pos {
		return nil, malformed("overlapping Mach-O slices")
	}

	if _, err := io.CopyN(io.Discard, s.r, offset-s.pos); err != nil {
		return nil, streamError(err)
	}

	buf := make([]byte, n)
	if _, err := io.ReadFull(s.r, buf); err != nil {
		return nil, streamError(err)
	}

	s.pos = offset + int64(n)

	return buf, nil
}

func streamError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return malformed("truncated Mach-O")
	}

	return fmt.Errorf("read Mach-O: %w", err)
}

type fatArch struct {
	cpuType    uint32
	cpuSubtype uint32
	offset     uint64
	size       uint64
}

// readSlices reads only the Mach-O headers, FAT table and load commands.
func readSlices(src headerSource, size int64) ([]Slice, error) {
	if size < fatHeaderSize {
		return nil, errNotMachO
	}

	head, err := src.read(0, fatHeaderSize)
	if err != nil {
		return nil, err
	}

	archs, fat, err := sliceTable(src, head, size)
	if err != nil {
		return nil, err
	}

	slices := make([]Slice, 0, len(archs))

	for _, arch := range archs {
		if arch.offset > uint64(size) || arch.size > uint64(size)-arch.offset {
			return nil, malformed("Mach-O slice exceeds file")
		}

		slice, err := readSlice(src, head, arch)
		if err != nil {
			return nil, err
		}

		if fat {
			if slice.CPUType != arch.cpuType {
				return nil, malformed("FAT entry CPU type %#x does not match slice header %#x", arch.cpuType, slice.CPUType)
			}

			// SUPF records are matched against the FAT entry's subtype.
			slice.CPUSubtype = arch.cpuSubtype
		}

		slices = append(slices, slice)
	}

	return slices, nil
}

// sliceTable returns the slices to parse, sorted by offset.
func sliceTable(src headerSource, head []byte, size int64) ([]fatArch, bool, error) {
	magic := binary.BigEndian.Uint32(head)
	if magic != magicFat32 && magic != magicFat64 {
		switch binary.LittleEndian.Uint32(head) {
		case magicMachO32, magicMachO64:
			return []fatArch{{offset: 0, size: uint64(size)}}, false, nil
		default:
			return nil, false, errNotMachO
		}
	}

	entrySize := fat32EntrySize
	if magic == magicFat64 {
		entrySize = fat64EntrySize
	}

	count := int(binary.BigEndian.Uint32(head[4:]))
	if count == 0 || count > maxFatArchs {
		return nil, false, errNotMachO
	}

	if int64(fatHeaderSize+count*entrySize) > size {
		return nil, false, malformed("invalid FAT architecture table")
	}

	table, err := src.read(fatHeaderSize, count*entrySize)
	if err != nil {
		return nil, false, err
	}

	archs := make([]fatArch, count)

	for i := range archs {
		entry := table[i*entrySize:]
		archs[i] = fatArch{
			cpuType:    binary.BigEndian.Uint32(entry),
			cpuSubtype: binary.BigEndian.Uint32(entry[4:]),
		}

		if entrySize == fat32EntrySize {
			archs[i].offset = uint64(binary.BigEndian.Uint32(entry[8:]))
			archs[i].size = uint64(binary.BigEndian.Uint32(entry[12:]))
		} else {
			archs[i].offset = binary.BigEndian.Uint64(entry[8:])
			archs[i].size = binary.BigEndian.Uint64(entry[16:])
		}
	}

	sort.Slice(archs, func(i, j int) bool { return archs[i].offset < archs[j].offset })

	return archs, true, nil
}

// readSlice reads one slice's header and load commands. head is the file's
// first eight bytes, reused for a thin file because the source cannot rewind.
func readSlice(src headerSource, head []byte, arch fatArch) (Slice, error) {
	if arch.size < machHeader64Size {
		return Slice{}, malformed("Mach-O slice too small")
	}

	offset := int64(arch.offset)

	var (
		header []byte
		err    error
	)

	if offset == 0 {
		var rest []byte

		rest, err = src.read(fatHeaderSize, machHeader64Size-fatHeaderSize)
		header = append(append([]byte{}, head...), rest...)
	} else {
		header, err = src.read(offset, machHeader64Size)
	}

	if err != nil {
		return Slice{}, err
	}

	headerSize, end, err := commandsEnd(header)
	if err != nil {
		return Slice{}, err
	}

	if uint64(end) > arch.size {
		return Slice{}, malformed("load commands exceed Mach-O slice")
	}

	commands := header[:min(end, machHeader64Size)]

	if end > machHeader64Size {
		rest, err := src.read(offset+machHeader64Size, end-machHeader64Size)
		if err != nil {
			return Slice{}, err
		}

		commands = append(commands, rest...)
	}

	return parseSlice(commands, headerSize, int(arch.offset), int(arch.size))
}

// commandsEnd returns the Mach-O header size and the offset just past the
// load commands, both relative to the slice.
func commandsEnd(header []byte) (int, int, error) {
	var headerSize int

	switch binary.LittleEndian.Uint32(header) {
	case magicMachO32:
		headerSize = machHeader32Size
	case magicMachO64:
		headerSize = machHeader64Size
	default:
		return 0, 0, malformed("invalid Mach-O header")
	}

	if binary.LittleEndian.Uint32(header[16:]) > maxLoadCommands {
		return 0, 0, malformed("invalid Mach-O header")
	}

	return headerSize, headerSize + int(binary.LittleEndian.Uint32(header[20:])), nil
}

// parseSlice walks the load commands in commands, which holds the slice from
// its header up to the end of its load commands.
func parseSlice(commands []byte, headerSize, offset, size int) (Slice, error) {
	slice := Slice{
		Offset:     offset,
		Size:       size,
		CPUType:    binary.LittleEndian.Uint32(commands[4:]),
		CPUSubtype: binary.LittleEndian.Uint32(commands[8:]),
	}
	ncmds := binary.LittleEndian.Uint32(commands[16:])
	end := len(commands)
	pos := headerSize
	encryptionCommands := 0

	for range ncmds {
		if pos+8 > end {
			return Slice{}, malformed("truncated load command")
		}

		cmd := binary.LittleEndian.Uint32(commands[pos:])
		cmdSize := int(binary.LittleEndian.Uint32(commands[pos+4:]))

		if cmdSize < 8 || pos+cmdSize > end {
			return Slice{}, malformed("invalid load command")
		}

		switch cmd {
		case lcEncryptionInfo, lcEncryptionInfo64:
			minSize := 20
			if cmd == lcEncryptionInfo64 {
				minSize = 24
			}

			if cmdSize < minSize {
				return Slice{}, malformed("short encryption info command")
			}

			encryptionCommands++
			slice.CryptOff = int(binary.LittleEndian.Uint32(commands[pos+8:]))
			slice.CryptSize = int(binary.LittleEndian.Uint32(commands[pos+12:]))
			slice.CryptID = binary.LittleEndian.Uint32(commands[pos+16:])
			slice.CryptIDOffset = offset + pos + 16
		case lcCodeSignature:
			if cmdSize >= 16 {
				slice.CodeSignatureOff = int(binary.LittleEndian.Uint32(commands[pos+8:]))
				slice.CodeSignatureSize = int(binary.LittleEndian.Uint32(commands[pos+12:]))
			}
		}

		pos += cmdSize
	}

	if pos != end {
		return Slice{}, malformed("load command sizes do not match Mach-O header")
	}

	if encryptionCommands > 1 {
		return Slice{}, malformed("expected one encryption command, found %d", encryptionCommands)
	}

	return slice, nil
}

func cpuName(cpuType uint32) string {
	switch cpuType {
	case cpuTypeARM64:
		return "arm64"
	case cpuTypeARM64_32:
		return "arm64_32"
	case cpuTypeARM:
		return "arm"
	case cpuTypeX86_64:
		return "x86_64"
	case cpuTypeX86:
		return "i386"
	default:
		return fmt.Sprintf("cpu %#x", cpuType)
	}
}
