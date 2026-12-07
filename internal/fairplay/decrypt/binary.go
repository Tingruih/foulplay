package decrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"math"
)

var (
	roundSelectors = [4][4][2]int{
		{{0, 1}, {2, 3}, {4, 5}, {6, 7}},
		{{2, 1}, {0, 3}, {4, 7}, {6, 5}},
		{{2, 0}, {4, 1}, {6, 3}, {7, 5}},
		{{1, 2}, {4, 0}, {7, 3}, {5, 6}},
	}
	roundConstants = [4]uint32{0x68547C2E, 0x7E05E1DE, 0xD495038B, 0x0AB24ADD}
	finalSelectors = [4][4]int{{0, 1, 2, 3}, {0, 2, 4, 6}, {0, 3, 5, 7}, {4, 5, 6, 7}}
	finalConstants = [4]uint32{0x5B7198C7, 0xEB5DE22C, 0x0F8AA8FA, 0xF6E1BB3F}
)

// BinaryResult describes one decrypted binary.
type BinaryResult struct {
	Pages int
	// Verified is true when every decrypted slice matched the pre-encryption
	// hashes of its code signature; false when a slice has no such table.
	Verified bool
	// Skipped lists encrypted slices left as they are; see classifySlice.
	Skipped []Slice
}

// Binary decrypts every encrypted slice of a Mach-O file that classifySlice
// accepts and sets their cryptid to 0. src is not modified.
func Binary(src []byte, records RecordFile, workKey [16]byte) ([]byte, BinaryResult, error) {
	out := append([]byte(nil), src...)

	result, err := decryptInPlace(out, records, workKey)
	if err != nil {
		return nil, BinaryResult{}, err
	}

	return out, result, nil
}

// decryptInPlace is Binary without the copy.
func decryptInPlace(data []byte, records RecordFile, workKey [16]byte) (BinaryResult, error) {
	slices, err := MachOSlices(data)
	if err != nil {
		return BinaryResult{}, err
	}

	work, err := aes.NewCipher(workKey[:])
	if err != nil {
		return BinaryResult{}, fmt.Errorf("create work-key cipher: %w", err)
	}

	result := BinaryResult{Verified: true}
	decrypted := 0

	for _, slice := range slices {
		verdict, err := classifySlice(slice, true)
		if err != nil {
			return BinaryResult{}, err
		}

		if verdict.outcome != outcomeDecrypt {
			if verdict.outcome == outcomeLeave {
				result.Skipped = append(result.Skipped, slice)
			}

			continue
		}

		pageRecords, err := records.sliceRecords(slice)
		if err != nil {
			return BinaryResult{}, err
		}

		if err := decryptPages(data, slice, pageRecords, work); err != nil {
			return BinaryResult{}, err
		}

		verified, err := verifyPlaintext(data, slice)
		if err != nil {
			return BinaryResult{}, err
		}

		binary.LittleEndian.PutUint32(data[slice.CryptIDOffset:], 0)

		result.Verified = result.Verified && verified
		result.Pages += slice.Pages()
		decrypted++
	}

	result.Verified = result.Verified && decrypted > 0

	return result, nil
}

func decryptPages(data []byte, slice Slice, pageRecords []byte, work cipher.Block) error {
	for page := range slice.Pages() {
		record := pageRecords[page*recordSize : (page+1)*recordSize]

		key, err := derivePageKey(work, record[:16], slice.firstPage()+page)
		if err != nil {
			return err
		}

		block, err := aes.NewCipher(key[:])
		if err != nil {
			return fmt.Errorf("create page cipher: %w", err)
		}

		start := slice.Offset + slice.CryptOff + page*pageSize
		cipher.NewCBCDecrypter(block, record[16:32]).CryptBlocks(data[start:start+pageSize], data[start:start+pageSize])
	}

	return nil
}

// words holds eight 16-bit values (one AES block read as big-endian uint16s),
// each kept in a uint32 so the arithmetic reads like core.py.
type words [8]uint32

// derivePageKey returns the AES-128 key of one page: three AES-ECB blocks
// under the work key, folded together with finish.
func derivePageKey(work cipher.Block, wrapped []byte, absoluteIndex int) ([16]byte, error) {
	var key [16]byte

	if len(wrapped) != 16 || absoluteIndex < 0 || absoluteIndex > math.MaxUint32 {
		return key, malformed("invalid wrapped record or page index")
	}

	var pageOffset [8]byte

	binary.BigEndian.PutUint64(pageOffset[:], uint64(absoluteIndex)<<12)

	var sources [3][16]byte

	copy(sources[0][:8], wrapped[8:16])
	copy(sources[0][8:], pageOffset[:])
	copy(sources[1][:], wrapped)
	copy(sources[2][:8], pageOffset[:])
	copy(sources[2][8:], wrapped[:8])

	var transformed [3]words

	for i, source := range sources {
		var out [16]byte

		work.Encrypt(out[:], source[:]) // single-block AES-ECB

		for j := range transformed[i] {
			transformed[i][j] = uint32(binary.BigEndian.Uint16(out[2*j:]))
		}
	}

	a, b, c := transformed[0], transformed[1], transformed[2]
	result := finish(xorWords(finish(xorWords(finish(a), b)), c))

	for i, w := range result {
		binary.BigEndian.PutUint16(key[2*i:], uint16(w))
	}

	return key, nil
}

// finish is core.py's finish(): four 16-bit mixing rounds, one 32-bit round,
// and a final XOR with the input.
func finish(state words) words {
	src := state

	for _, selectors := range roundSelectors {
		var dst words

		for i, pair := range selectors {
			// The 17-bit sum keeps its carry; the square is truncated to 32 bits.
			mixed := uint64(src[pair[0]]) + uint64(src[pair[1]])
			square := mixed * mixed
			x := uint32(square) ^ uint32(mixed>>16) ^ roundConstants[i]
			dst[2*i] = x & 0xFFFF
			dst[2*i+1] = x >> 16
		}

		src = dst
	}

	var dst words

	for i, quartet := range finalSelectors {
		a := src[quartet[1]]<<16 | src[quartet[0]]
		b := src[quartet[3]]<<16 | src[quartet[2]]
		// uint32 addition drops the carry; the 64-bit square keeps both halves.
		mixed := uint64(a + b)
		square := mixed * mixed
		x := uint32(square) ^ uint32(square>>32) ^ finalConstants[i]
		dst[2*i] = x & 0xFFFF
		dst[2*i+1] = x >> 16
	}

	return xorWords(state, dst)
}

func xorWords(a, b words) words {
	for i := range a {
		a[i] ^= b[i]
	}

	return a
}
