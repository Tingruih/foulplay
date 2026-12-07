package decrypt

import (
	"encoding/binary"
	"strings"
)

const (
	recordSize = 32 // 16-byte wrapped page secret + 16-byte CBC IV

	supfFileHeaderSize  = 12
	supfV3HeaderSize    = 32 // includes a 20-byte SHA-1
	supfV5HeaderSize    = 12
	supfMaxArchitecture = 16

	suppV1CountOffset = 24 // variant, 3-byte tag, 20-byte SHA-1 (of the code signature for a thin binary)
	suppV4CountOffset = 4
)

// knownTags are the format tags (bytes 1..3) of SUPF and variant-4 SUPP files.
// fairplay-decrypt accepts 507, 510 and 612; the others were added by
// ipadecrypt after real downloads failed on them. foulplay's own samples have
// 405 (2016), 510 (tvOS, visionOS) and 612 (current iOS).
var knownTags = map[string]bool{
	"319": true, "322": true, "325": true, "328": true, "405": true,
	"502": true, "507": true, "510": true, "611": true, "612": true,
}

// RecordFile holds the per-page records of one binary. Two formats exist side
// by side in SC_Info:
//
//   - SUPF (.supf version 3, .v5.supf version 5): one record table per
//     architecture, looked up by CPU type and subtype.
//   - SUPP (.supp variant 1, .v4.supp variant 4): a single table indexed by
//     absolute file page, covering every slice of a FAT file.
type RecordFile struct {
	data []byte
	supp bool
}

// ParseRecordFile checks the header of a SUPF or SUPP file; name decides the
// format by its suffix.
func ParseRecordFile(name string, data []byte) (RecordFile, error) {
	file := RecordFile{data: data, supp: strings.HasSuffix(name, ".supp")}

	if file.supp {
		if len(data) < suppV4CountOffset+4 {
			return RecordFile{}, malformed("truncated SUPP header")
		}

		switch data[0] {
		case 1:
			// Variant 1 does not need a known tag: Authenticator 2.1.0 (2013)
			// has bytes 66 98 c6 there, 3.0.1205 (2016) has "405" and current
			// tvOS/visionOS apps have "510". All share one layout, and
			// suppRecords bounds-checks the count against the file. The cost:
			// a future variant-1 file with another layout would decrypt to
			// garbage, caught only for binaries with pre-encryption hashes.
			if len(data) < suppV1CountOffset+4 {
				return RecordFile{}, malformed("truncated SUPP header")
			}
		case 4:
			if !knownTags[string(data[1:4])] {
				return RecordFile{}, unsupported("unknown SUPP tag %q", data[1:4])
			}
		default:
			return RecordFile{}, unsupported("unknown SUPP variant %d", data[0])
		}

		return file, nil
	}

	switch {
	case len(data) < supfFileHeaderSize:
		return RecordFile{}, malformed("truncated SUPF header")
	case data[0] != 3 && data[0] != 5:
		return RecordFile{}, unsupported("unknown SUPF version %d", data[0])
	case !knownTags[string(data[1:4])]:
		return RecordFile{}, unsupported("unknown SUPF tag %q", data[1:4])
	}

	return file, nil
}

// sliceRecords returns the records of the slice's encrypted pages in order.
func (f RecordFile) sliceRecords(slice Slice) ([]byte, error) {
	if f.supp {
		return f.suppRecords(slice)
	}

	return f.supfRecords(slice)
}

func (f RecordFile) supfRecords(slice Slice) ([]byte, error) {
	supf := f.data

	headerSize := supfV5HeaderSize
	if supf[0] == 3 {
		headerSize = supfV3HeaderSize
	}

	count := int(binary.BigEndian.Uint32(supf[8:]))
	if count == 0 || count > supfMaxArchitecture {
		return nil, malformed("invalid SUPF architecture count")
	}

	pos := supfFileHeaderSize

	for range count {
		if pos+4+headerSize > len(supf) {
			return nil, malformed("truncated SUPF architecture header")
		}

		length := int(binary.BigEndian.Uint32(supf[pos:]))
		cpuType := binary.BigEndian.Uint32(supf[pos+4:])
		cpuSubtype := binary.BigEndian.Uint32(supf[pos+8:])

		if length < headerSize || pos+4+length > len(supf) {
			return nil, malformed("invalid SUPF architecture length")
		}

		if cpuType == slice.CPUType && cpuSubtype == slice.CPUSubtype {
			pages := int(binary.BigEndian.Uint32(supf[pos+headerSize:]))
			if pages < slice.Pages() || length < headerSize+pages*recordSize {
				return nil, malformed("SUPF %s page records are incomplete", slice.CPU())
			}

			start := pos + 4 + headerSize

			return supf[start : start+slice.Pages()*recordSize], nil
		}

		pos += length + 4
	}

	return nil, malformed("SUPF has no record for %s subtype %d", slice.CPU(), slice.CPUSubtype)
}

func (f RecordFile) suppRecords(slice Slice) ([]byte, error) {
	supp := f.data

	countOffset := suppV4CountOffset
	if supp[0] == 1 {
		countOffset = suppV1CountOffset
	}

	count := int(binary.BigEndian.Uint32(supp[countOffset:]))
	start := countOffset + 4

	if start+count*recordSize > len(supp) {
		return nil, malformed("truncated SUPP page records")
	}

	first, last := slice.firstPage(), slice.firstPage()+slice.Pages()
	if last > count {
		return nil, malformed("SUPP has %d page records, need %d", count, last)
	}

	return supp[start+first*recordSize : start+last*recordSize], nil
}
