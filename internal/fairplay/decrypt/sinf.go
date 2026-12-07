package decrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/binary"
	"fmt"
)

// CredentialSize is the length of an account credential in bytes.
const CredentialSize = 16

const (
	atomHeaderSize    = 8
	privLengthTrailer = 440 // 432-byte record plus an 8-byte zero trailer
	privLengthPlain   = 448 // 448-byte record, no trailer
	privTrailerSize   = 8
	credentialXOR     = '0'
	arcadeKeyType     = 4
)

// Credential is the 16-byte account-bound secret that unwraps SINF priv
// records. It is a key: never log or print it.
type Credential [CredentialSize]byte

// ParseCredential checks the length of a raw credential.
func ParseCredential(raw []byte) (Credential, error) {
	var credential Credential
	if len(raw) != CredentialSize {
		return credential, malformed("credential must contain exactly %d bytes, got %d", CredentialSize, len(raw))
	}

	copy(credential[:], raw)

	return credential, nil
}

type atom struct {
	kind  string
	start int // first payload byte
	end   int // one past the last payload byte
}

// SINF is a parsed FairPlay SINF atom tree (SC_Info/<name>.sinf). Only the
// fields inside its single "schi" container are exposed.
type SINF struct {
	data []byte
	schi atom
}

// ParseSINF validates the outer sinf/schi structure. It keeps a reference to
// data, which must not be modified afterwards.
func ParseSINF(data []byte) (*SINF, error) {
	roots, err := atomChildren(data, 0, len(data))
	if err != nil {
		return nil, err
	}

	if len(roots) != 1 || roots[0].kind != "sinf" {
		return nil, malformed("expected outer sinf atom")
	}

	schi, err := singleChild(data, roots[0], "schi")
	if err != nil {
		return nil, err
	}

	return &SINF{data: data, schi: schi}, nil
}

// Field returns the payload of the single schi child of the given four-byte
// kind, such as "name", "iviv", "priv", "user" or "key ".
func (s *SINF) Field(kind string) ([]byte, error) {
	field, err := singleChild(s.data, s.schi, kind)
	if err != nil {
		return nil, err
	}

	return s.data[field.start:field.end], nil
}

// User returns the 32-bit account identifier from the "user" field, the key
// under which credentials are stored.
func (s *SINF) User() (uint32, error) {
	user, err := s.Field("user")
	if err != nil {
		return 0, err
	}

	if len(user) != 4 {
		return 0, malformed("SINF user field is %d bytes, want 4", len(user))
	}

	return binary.BigEndian.Uint32(user), nil
}

// IsArcade reports whether the app is licensed through Apple Arcade. Its
// SINF unwraps only with the account's separate Arcade credential.
func (s *SINF) IsArcade() bool {
	key, err := s.Field("key ")

	return err == nil && len(key) == 4 && key[0] == arcadeKeyType
}

// WorkKey unwraps the app's work key from the SINF priv record. It returns
// ErrWrongCredential when the credential belongs to another account (or is
// the regular credential of an Arcade app).
func WorkKey(credential Credential, sinf *SINF) ([16]byte, error) {
	var work [16]byte

	name, err := sinf.Field("name")
	if err != nil {
		return work, err
	}

	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}

	iviv, err := sinf.Field("iviv")
	if err != nil {
		return work, err
	}

	priv, err := sinf.Field("priv")
	if err != nil {
		return work, err
	}

	switch len(priv) {
	case privLengthTrailer:
		if !bytes.Equal(priv[len(priv)-privTrailerSize:], make([]byte, privTrailerSize)) {
			return work, malformed("SINF priv-record trailer is not zero")
		}

		priv = priv[:len(priv)-privTrailerSize]
	case privLengthPlain:
	default:
		return work, unsupported("SINF priv-record length %d (want %d or %d)", len(priv), privLengthTrailer, privLengthPlain)
	}

	if len(iviv) != aes.BlockSize {
		return work, malformed("SINF iviv is %d bytes, want %d", len(iviv), aes.BlockSize)
	}

	iv := md5.Sum(append(append([]byte{}, name...), iviv...))

	var key [CredentialSize]byte
	for i := range key {
		key[i] = credential[i] ^ credentialXOR
	}

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return work, fmt.Errorf("create priv-record cipher: %w", err)
	}

	plain := make([]byte, len(priv))
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(plain, priv)

	if string(plain[0:4]) != "itun" || string(plain[20:24]) != "key " || string(plain[44:48]) != "iviv" {
		return work, ErrWrongCredential
	}

	copy(work[:], plain[24:40])

	return work, nil
}

func singleChild(data []byte, parent atom, kind string) (atom, error) {
	children, err := atomChildren(data, parent.start, parent.end)
	if err != nil {
		return atom{}, err
	}

	var (
		match atom
		count int
	)

	for _, child := range children {
		if child.kind == kind {
			match = child
			count++
		}
	}

	if count != 1 {
		return atom{}, malformed("expected one %q atom in %q, found %d", kind, parent.kind, count)
	}

	return match, nil
}

func atomChildren(data []byte, start, end int) ([]atom, error) {
	var children []atom

	for offset := start; offset < end; {
		if offset+atomHeaderSize > end {
			return nil, malformed("truncated SINF atom")
		}

		size := int(binary.BigEndian.Uint32(data[offset:]))
		if size < atomHeaderSize || offset+size > end {
			return nil, malformed("invalid SINF atom size at %#x", offset)
		}

		children = append(children, atom{
			kind:  string(data[offset+4 : offset+8]),
			start: offset + atomHeaderSize,
			end:   offset + size,
		})
		offset += size
	}

	return children, nil
}
