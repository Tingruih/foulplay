package decrypt

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // CodeDirectories may use SHA-1 page hashes.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
)

const (
	csMagicEmbeddedSignature = 0xFADE0CC0
	csMagicCodeDirectory     = 0xFADE0C02
	csSlotCodeDirectory      = 0
	csSlotAlternateFirst     = 0x1000
	csSlotAlternateLast      = 0x1004
	csSuperBlobHeaderSize    = 12
	csBlobIndexSize          = 8

	// CodeDirectory version that added preEncryptOffset (codeLimit64 came
	// earlier, in 0x20300).
	csSupportsPreEncrypt = 0x20500
	csDirectoryMinSize   = 96 // through preEncryptOffset

	csHashSHA1          = 1
	csHashSHA256        = 2
	csHashSHA256Trunc20 = 3
	csHashSHA384        = 4
)

// verifyPlaintext checks the decrypted pages of slice against the
// pre-encryption page hashes that CodeDirectory version 0x20500 and later
// carry (one hash per code page, computed before FairPlay encryption).
//
// It returns true when at least one CodeDirectory had such a table and every
// page overlapping the encrypted range matched, false when no table exists,
// and ErrVerification on any mismatch. data is the whole file.
func verifyPlaintext(data []byte, slice Slice) (bool, error) {
	if slice.CodeSignatureSize == 0 {
		return false, nil
	}

	sliceData := data[slice.Offset : slice.Offset+slice.Size]
	start, end := slice.CodeSignatureOff, slice.CodeSignatureOff+slice.CodeSignatureSize

	if end > len(sliceData) {
		return false, nil
	}

	blob := sliceData[start:end]
	if len(blob) < csSuperBlobHeaderSize || binary.BigEndian.Uint32(blob) != csMagicEmbeddedSignature {
		return false, nil
	}

	count := int(binary.BigEndian.Uint32(blob[8:]))
	if csSuperBlobHeaderSize+count*csBlobIndexSize > len(blob) {
		return false, nil
	}

	verified := false

	for i := range count {
		index := blob[csSuperBlobHeaderSize+i*csBlobIndexSize:]
		slot := binary.BigEndian.Uint32(index)
		offset := int(binary.BigEndian.Uint32(index[4:]))

		if slot != csSlotCodeDirectory && (slot < csSlotAlternateFirst || slot > csSlotAlternateLast) {
			continue
		}

		if offset+8 > len(blob) || binary.BigEndian.Uint32(blob[offset:]) != csMagicCodeDirectory {
			continue
		}

		ok, err := verifyDirectory(blob[offset:], sliceData, slice)
		if err != nil {
			return false, err
		}

		verified = verified || ok
	}

	return verified, nil
}

func verifyDirectory(directory, sliceData []byte, slice Slice) (bool, error) {
	if len(directory) < csDirectoryMinSize {
		return false, nil
	}

	length := int(binary.BigEndian.Uint32(directory[4:]))
	if length < csDirectoryMinSize || length > len(directory) {
		return false, nil
	}

	directory = directory[:length]

	version := binary.BigEndian.Uint32(directory[8:])
	preEncryptOffset := int(binary.BigEndian.Uint32(directory[92:]))

	if version < csSupportsPreEncrypt || preEncryptOffset == 0 {
		return false, nil
	}

	codeSlots := int(binary.BigEndian.Uint32(directory[28:]))
	codeLimit := uint64(binary.BigEndian.Uint32(directory[32:]))

	// Every version with preEncryptOffset also has codeLimit64.
	if limit64 := binary.BigEndian.Uint64(directory[56:]); limit64 != 0 {
		codeLimit = limit64
	}

	hashSize, hashType, pageShift := int(directory[36]), directory[37], directory[39]

	newHash := pageHash(hashType)
	if newHash == nil || hashSize == 0 || hashSize > newHash().Size() || pageShift == 0 || pageShift > 24 {
		return false, nil
	}

	page := 1 << pageShift
	first := slice.CryptOff / page
	last := (slice.CryptOff + slice.CryptSize - 1) / page

	// The signed code must cover the whole encrypted range, or the table
	// cannot vouch for all of it. A signature produced by codesign always
	// does, since it lies after __TEXT; this rejects a malformed one that
	// would otherwise leave pages unchecked yet report them verified.
	if codeLimit > uint64(len(sliceData)) || codeLimit < uint64(slice.CryptOff+slice.CryptSize) ||
		last >= codeSlots || preEncryptOffset+codeSlots*hashSize > len(directory) {
		return false, nil
	}

	for i := first; i <= last; i++ {
		lo, hi := i*page, min((i+1)*page, int(codeLimit))

		h := newHash()
		h.Write(sliceData[lo:hi])

		want := directory[preEncryptOffset+i*hashSize : preEncryptOffset+(i+1)*hashSize]
		if !bytes.Equal(h.Sum(nil)[:hashSize], want) {
			return false, verificationFailed("%s code page %d does not match its pre-encryption hash", slice.CPU(), i)
		}
	}

	return true, nil
}

func pageHash(hashType byte) func() hash.Hash {
	switch hashType {
	case csHashSHA1:
		return sha1.New
	case csHashSHA256, csHashSHA256Trunc20:
		return sha256.New
	case csHashSHA384:
		return sha512.New384
	default:
		return nil
	}
}
