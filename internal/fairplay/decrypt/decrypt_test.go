package decrypt

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The expected values in testdata come from fairplay-decrypt (core.py and
// decrypt.py) via testdata/gen_vectors.py. Formats the Python implementation
// does not handle (arm64_32, arm, SUPP, code-signature checks) are built here
// with derivePageKey, which the oracle vectors pin down.

func TestDecrypt(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Decrypt Suite")
}

// --- testdata helpers ----------------------------------------------------------

func readTestdata(parts ...string) []byte {
	data, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, parts...)...))
	Expect(err).NotTo(HaveOccurred())

	return data
}

func readJSON(target any, parts ...string) {
	Expect(json.Unmarshal(readTestdata(parts...), target)).To(Succeed())
}

func unhex(s string) []byte {
	data, err := hex.DecodeString(s)
	Expect(err).NotTo(HaveOccurred())

	return data
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:])
}

func testCredential() Credential {
	credential, err := ParseCredential(readTestdata("credential.bin"))
	Expect(err).NotTo(HaveOccurred())

	return credential
}

func wrongCredential() Credential {
	credential := testCredential()
	credential[0] ^= 1

	return credential
}

func testSINF() *SINF {
	sinf, err := ParseSINF(readTestdata("binaries", "thin_v5.sinf"))
	Expect(err).NotTo(HaveOccurred())

	return sinf
}

// testWorkKey is the work key every synthetic sample is encrypted under.
func testWorkKey() [16]byte {
	key, err := WorkKey(testCredential(), testSINF())
	Expect(err).NotTo(HaveOccurred())

	return key
}

func recordFile(name string, data []byte) RecordFile {
	file, err := ParseRecordFile(name, data)
	Expect(err).NotTo(HaveOccurred())

	return file
}

func expectedBinaries() map[string]struct {
	Pages  int    `json:"pages"`
	SHA256 string `json:"sha256"`
} {
	var expected map[string]struct {
		Pages  int    `json:"pages"`
		SHA256 string `json:"sha256"`
	}

	readJSON(&expected, "binaries", "expected.json")

	return expected
}

// --- synthetic Mach-O builder ---------------------------------------------------

type sliceSpec struct {
	cpuType, cpuSubtype uint32
	is64                bool
	cryptOff, pages     int
	sign                bool // add a CodeDirectory 0x20500 with pre-encryption hashes
}

// buildThin returns a plaintext thin Mach-O (cryptid 1) and random page records.
func buildThin(rng *rand.Rand, spec sliceSpec) ([]byte, []byte) {
	headerSize, encSize, encCmd := machHeader32Size, 20, uint32(lcEncryptionInfo)
	if spec.is64 {
		headerSize, encSize, encCmd = machHeader64Size, 24, lcEncryptionInfo64
	}

	ncmds, cmdsSize := 1, encSize
	if spec.sign {
		ncmds, cmdsSize = 2, encSize+16
	}

	codeLimit := spec.cryptOff + spec.pages*pageSize + pageSize
	size := codeLimit

	var signature []byte
	if spec.sign {
		signature = make([]byte, 12+8+96+(codeLimit/pageSize)*32)
		size += len(signature)
	}

	data := randomBytes(rng, size)
	magic := uint32(magicMachO32)

	if spec.is64 {
		magic = magicMachO64
	}

	le := binary.LittleEndian
	le.PutUint32(data[0:], magic)
	le.PutUint32(data[4:], spec.cpuType)
	le.PutUint32(data[8:], spec.cpuSubtype)
	le.PutUint32(data[12:], 2)
	le.PutUint32(data[16:], uint32(ncmds))
	le.PutUint32(data[20:], uint32(cmdsSize))
	le.PutUint32(data[24:], 0)

	pos := headerSize
	le.PutUint32(data[pos:], encCmd)
	le.PutUint32(data[pos+4:], uint32(encSize))
	le.PutUint32(data[pos+8:], uint32(spec.cryptOff))
	le.PutUint32(data[pos+12:], uint32(spec.pages*pageSize))
	le.PutUint32(data[pos+16:], 1)

	if spec.is64 {
		le.PutUint32(data[pos+20:], 0)
	}

	pos += encSize

	if spec.sign {
		le.PutUint32(data[pos:], lcCodeSignature)
		le.PutUint32(data[pos+4:], 16)
		le.PutUint32(data[pos+8:], uint32(codeLimit))
		le.PutUint32(data[pos+12:], uint32(len(signature)))
		writeSignature(data, codeLimit, signature)
	}

	return data, randomBytes(rng, spec.pages*recordSize)
}

// writeSignature appends a SuperBlob holding one CodeDirectory whose
// pre-encryption table hashes every code page of data[:codeLimit].
func writeSignature(data []byte, codeLimit int, signature []byte) {
	be := binary.BigEndian
	be.PutUint32(signature[0:], csMagicEmbeddedSignature)
	be.PutUint32(signature[4:], uint32(len(signature)))
	be.PutUint32(signature[8:], 1)
	be.PutUint32(signature[12:], csSlotCodeDirectory)
	be.PutUint32(signature[16:], 20)

	directory := signature[20:]
	slots := codeLimit / pageSize

	be.PutUint32(directory[0:], csMagicCodeDirectory)
	be.PutUint32(directory[4:], uint32(len(directory)))
	be.PutUint32(directory[8:], csSupportsPreEncrypt)
	be.PutUint32(directory[28:], uint32(slots))
	be.PutUint32(directory[32:], uint32(codeLimit))
	directory[36], directory[37], directory[39] = 32, csHashSHA256, 12
	be.PutUint64(directory[56:], 0)
	be.PutUint32(directory[92:], 96)

	for i := range slots {
		sum := sha256.Sum256(data[i*pageSize : (i+1)*pageSize])
		copy(directory[96+i*32:], sum[:])
	}

	copy(data[codeLimit:], signature)
}

func randomBytes(rng *rand.Rand, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(rng.Uint32())
	}

	return out
}

// encryptSlice is the inverse of decryptPages.
func encryptSlice(data []byte, slice Slice, records []byte, workKey [16]byte) {
	work, err := aes.NewCipher(workKey[:])
	Expect(err).NotTo(HaveOccurred())

	for page := range slice.Pages() {
		record := records[page*recordSize : (page+1)*recordSize]
		key, err := derivePageKey(work, record[:16], slice.firstPage()+page)
		Expect(err).NotTo(HaveOccurred())

		block, err := aes.NewCipher(key[:])
		Expect(err).NotTo(HaveOccurred())

		start := slice.Offset + slice.CryptOff + page*pageSize
		cipher.NewCBCEncrypter(block, record[16:32]).CryptBlocks(data[start:start+pageSize], data[start:start+pageSize])
	}
}

// buildFat lays thin slices out in a FAT32 file at 16 KiB alignment.
func buildFat(rng *rand.Rand, thins [][]byte, specs []sliceSpec) []byte {
	offset := 0x4000
	offsets := make([]int, len(thins))

	for i, thin := range thins {
		offsets[i] = offset
		offset += (len(thin) + 0x3FFF) &^ 0x3FFF
	}

	out := randomBytes(rng, offset)
	binary.BigEndian.PutUint32(out[0:], magicFat32)
	binary.BigEndian.PutUint32(out[4:], uint32(len(thins)))

	for i, thin := range thins {
		entry := out[8+i*fat32EntrySize:]
		binary.BigEndian.PutUint32(entry[0:], specs[i].cpuType)
		binary.BigEndian.PutUint32(entry[4:], specs[i].cpuSubtype)
		binary.BigEndian.PutUint32(entry[8:], uint32(offsets[i]))
		binary.BigEndian.PutUint32(entry[12:], uint32(len(thin)))
		binary.BigEndian.PutUint32(entry[16:], 14)
		copy(out[offsets[i]:], thin)
	}

	return out
}

type supfArch struct {
	cpuType, cpuSubtype uint32
	records             []byte
}

func buildSUPF(archs ...supfArch) []byte {
	out := []byte{5, '6', '1', '2', 0, 0, 0, 0}
	out = binary.BigEndian.AppendUint32(out, uint32(len(archs)))

	for _, arch := range archs {
		out = binary.BigEndian.AppendUint32(out, uint32(supfV5HeaderSize+len(arch.records)))
		out = binary.BigEndian.AppendUint32(out, arch.cpuType)
		out = binary.BigEndian.AppendUint32(out, arch.cpuSubtype)
		out = binary.BigEndian.AppendUint32(out, uint32(len(arch.records)/recordSize))
		out = append(out, arch.records...)
	}

	return out
}

// buildSUPP builds a variant-4 SUPP covering pages [0, endPage) from the
// records of each encrypted slice; other pages get zero records.
func buildSUPP(endPage int, slices []Slice, records [][]byte) []byte {
	table := make([]byte, endPage*recordSize)
	for i, slice := range slices {
		copy(table[slice.firstPage()*recordSize:], records[i])
	}

	out := []byte{4, '6', '1', '2'}
	out = binary.BigEndian.AppendUint32(out, uint32(endPage))
	out = append(out, table...)

	return append(out, make([]byte, 4+128)...) // empty certificate + signature
}

// cleared returns data with every encrypted slice's cryptid set to 0, which is
// what a correct decryption of the encrypted copy must produce.
func cleared(data []byte) []byte {
	out := append([]byte(nil), data...)

	parsed, err := MachOSlices(out)
	Expect(err).NotTo(HaveOccurred())

	for _, slice := range parsed {
		if slice.Encrypted() && slice.decryptable() {
			binary.LittleEndian.PutUint32(out[slice.CryptIDOffset:], 0)
		}
	}

	return out
}

type watchSample struct {
	plain, encrypted, supf []byte // plain has cryptid 0
	parsed                 []Slice
	records                [][]byte
}

// suppFile builds a variant-4 SUPP equivalent to the sample's SUPF.
func (w watchSample) suppFile() []byte {
	last := w.parsed[1].firstPage() + w.parsed[1].Pages()

	return buildSUPP(last, w.parsed, w.records)
}

// watchFat builds a FAT of an arm64 slice (64-bit header) and an arm64_32
// slice (32-bit header), both signed, like an Apple Watch binary.
func watchFat(rng *rand.Rand) watchSample {
	specs := []sliceSpec{
		{cpuType: cpuTypeARM64, cpuSubtype: 0, is64: true, cryptOff: 0x4000, pages: 3, sign: true},
		{cpuType: cpuTypeARM64_32, cpuSubtype: 1, is64: false, cryptOff: 0x4000, pages: 2, sign: true},
	}

	thins := make([][]byte, len(specs))
	records := make([][]byte, len(specs))

	for i, spec := range specs {
		thins[i], records[i] = buildThin(rng, spec)
	}

	plain := buildFat(rng, thins, specs)

	parsed, err := MachOSlices(plain)
	Expect(err).NotTo(HaveOccurred())

	encrypted := append([]byte(nil), plain...)
	for i, slice := range parsed {
		encryptSlice(encrypted, slice, records[i], testWorkKey())
	}

	return watchSample{
		plain:     cleared(plain),
		encrypted: encrypted,
		supf: buildSUPF(
			supfArch{cpuTypeARM64, 0, records[0]},
			supfArch{cpuTypeARM64_32, 1, records[1]},
		),
		parsed:  parsed,
		records: records,
	}
}

// --- specs ------------------------------------------------------------------------

var _ = Describe("oracle vectors", func() {
	var vectors struct {
		Finish []struct {
			In  [8]uint32 `json:"in"`
			Out [8]uint32 `json:"out"`
		} `json:"finish"`
		PageKey []struct {
			Wrapped string `json:"wrapped"`
			Index   int    `json:"index"`
			Work    string `json:"work"`
			Key     string `json:"key"`
		} `json:"page_key"`
		WorkKey struct {
			SINF       string `json:"sinf"`
			Credential string `json:"credential"`
			Work       string `json:"work"`
		} `json:"work_key"`
	}

	BeforeEach(func() {
		readJSON(&vectors, "vectors.json")
	})

	It("matches finish", func() {
		Expect(vectors.Finish).NotTo(BeEmpty())

		for _, vector := range vectors.Finish {
			Expect(finish(vector.In)).To(Equal(words(vector.Out)), "input %v", vector.In)
		}
	})

	It("matches the page-key derivation", func() {
		Expect(vectors.PageKey).NotTo(BeEmpty())

		for _, vector := range vectors.PageKey {
			work, err := aes.NewCipher(unhex(vector.Work))
			Expect(err).NotTo(HaveOccurred())

			key, err := derivePageKey(work, unhex(vector.Wrapped), vector.Index)
			Expect(err).NotTo(HaveOccurred())
			Expect(hex.EncodeToString(key[:])).To(Equal(vector.Key), "index %d", vector.Index)
		}
	})

	It("matches the work-key derivation", func() {
		sinf, err := ParseSINF(unhex(vectors.WorkKey.SINF))
		Expect(err).NotTo(HaveOccurred())

		credential, err := ParseCredential(unhex(vectors.WorkKey.Credential))
		Expect(err).NotTo(HaveOccurred())

		work, err := WorkKey(credential, sinf)
		Expect(err).NotTo(HaveOccurred())
		Expect(hex.EncodeToString(work[:])).To(Equal(vectors.WorkKey.Work))
	})

	It("rejects page indexes outside 32 bits", func() {
		work, err := aes.NewCipher(make([]byte, 16))
		Expect(err).NotTo(HaveOccurred())

		_, err = derivePageKey(work, make([]byte, 16), 1<<32)
		Expect(err).To(MatchError(ErrMalformed))
	})
})

var _ = Describe("Binary", func() {
	DescribeTable("matches the oracle byte for byte",
		func(name string, skipped int) {
			expected := expectedBinaries()[name]
			src := readTestdata("binaries", name+".bin")
			original := append([]byte(nil), src...)

			out, result, err := Binary(src, recordFile(name+".supf", readTestdata("binaries", name+".supf")), testWorkKey())
			Expect(err).NotTo(HaveOccurred())
			Expect(result.Pages).To(Equal(expected.Pages))
			Expect(result.Skipped).To(HaveLen(skipped))
			Expect(result.Verified).To(BeFalse(), "the oracle samples are unsigned")
			Expect(sha256Hex(out)).To(Equal(expected.SHA256))
			Expect(src).To(Equal(original), "input must not be modified")
		},
		Entry("thin arm64, SUPF v5", "thin_v5", 0),
		Entry("FAT32 with an encrypted x86_64 slice and two arm64 subtypes, SUPF v3", "fat32_v3", 1),
		Entry("FAT64, SUPF v5", "fat64_v5", 0),
		Entry("already decrypted", "unencrypted", 0),
	)

	It("decrypts and verifies an arm64 + arm64_32 Watch binary", func() {
		w := watchFat(rand.New(rand.NewPCG(1, 2)))

		out, result, err := Binary(w.encrypted, recordFile("W.v5.supf", w.supf), testWorkKey())
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(Equal(w.plain))
		Expect(result.Pages).To(Equal(5))
		Expect(result.Verified).To(BeTrue())
	})

	It("decrypts and verifies a thin armv7 binary", func() {
		plain, records := buildThin(rand.New(rand.NewPCG(3, 4)), sliceSpec{cpuType: cpuTypeARM, cpuSubtype: 9, cryptOff: 0x1000, pages: 2, sign: true})

		parsed, err := MachOSlices(plain)
		Expect(err).NotTo(HaveOccurred())

		encrypted := append([]byte(nil), plain...)
		encryptSlice(encrypted, parsed[0], records, testWorkKey())

		out, result, err := Binary(encrypted, recordFile("A.supf", buildSUPF(supfArch{cpuTypeARM, 9, records})), testWorkKey())
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(Equal(cleared(plain)))
		Expect(result.Verified).To(BeTrue())
	})

	It("gives the same result from SUPP as from SUPF", func() {
		w := watchFat(rand.New(rand.NewPCG(5, 6)))

		out, _, err := Binary(w.encrypted, recordFile("W.v4.supp", w.suppFile()), testWorkKey())
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(Equal(w.plain))
	})

	It("reads SUPP variant 1 as well as variant 4", func() {
		w := watchFat(rand.New(rand.NewPCG(7, 8)))
		v1 := append(append([]byte{1, '6', '1', '2'}, make([]byte, 20)...), w.suppFile()[4:]...)

		out, _, err := Binary(w.encrypted, recordFile("W.supp", v1), testWorkKey())
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(Equal(w.plain))
	})

	It("fails closed when a page does not match its pre-encryption hash", func() {
		w := watchFat(rand.New(rand.NewPCG(9, 10)))
		w.records[1][0] ^= 1 // wrong wrapped secret for arm64_32 page 0

		_, _, err := Binary(w.encrypted, recordFile("W.v5.supf", buildSUPF(
			supfArch{cpuTypeARM64, 0, w.records[0]},
			supfArch{cpuTypeARM64_32, 1, w.records[1]},
		)), testWorkKey())
		Expect(err).To(MatchError(ErrVerification))
		Expect(err.Error()).To(ContainSubstring("arm64_32"))
	})

	It("rejects a SUPF without a record for the slice", func() {
		w := watchFat(rand.New(rand.NewPCG(11, 12)))

		_, _, err := Binary(w.encrypted, recordFile("W.v5.supf", buildSUPF(supfArch{cpuTypeARM64, 0, w.records[0]})), testWorkKey())
		Expect(err).To(MatchError(ContainSubstring("no record for arm64_32 subtype 1")))
	})

	It("rejects unknown SUPF versions and tags", func() {
		supf := readTestdata("binaries", "thin_v5.supf")

		for _, mutate := range []func([]byte){
			func(b []byte) { b[0] = 4 },
			func(b []byte) { copy(b[1:4], "999") },
		} {
			bad := append([]byte(nil), supf...)
			mutate(bad)

			_, err := ParseRecordFile("x.supf", bad)
			Expect(err).To(MatchError(ErrUnsupported))
		}
	})

	It("rejects cryptid values other than 0 and 1", func() {
		bin := append([]byte(nil), readTestdata("binaries", "thin_v5.bin")...)
		binary.LittleEndian.PutUint32(bin[32+24+16:], 2)

		_, _, err := Binary(bin, recordFile("x.supf", readTestdata("binaries", "thin_v5.supf")), testWorkKey())
		Expect(err).To(MatchError(ErrUnsupported))
	})

	It("rejects files that are not Mach-O", func() {
		_, err := MachOSlices([]byte("PK\x03\x04 not a binary"))
		Expect(err).To(MatchError(ErrUnsupported))
	})

	It("rejects a truncated Mach-O", func() {
		_, err := MachOSlices(readTestdata("binaries", "thin_v5.bin")[:40])
		Expect(err).To(MatchError(ErrMalformed))
	})

	It("parses the same slices from a stream as from memory", func() {
		w := watchFat(rand.New(rand.NewPCG(13, 14)))

		for _, data := range [][]byte{w.encrypted, readTestdata("binaries", "fat32_v3.bin"), readTestdata("binaries", "thin_v5.bin")} {
			fromMemory, err := MachOSlices(data)
			Expect(err).NotTo(HaveOccurred())

			fromStream, err := readSlices(&streamSource{r: bytes.NewReader(data)}, int64(len(data)))
			Expect(err).NotTo(HaveOccurred())
			Expect(fromStream).To(Equal(fromMemory))
		}
	})
})

var _ = Describe("SINF", func() {
	It("exposes the user field", func() {
		_, err := testSINF().User()
		Expect(err).NotTo(HaveOccurred())
	})

	It("rejects a truncated atom tree", func() {
		raw := readTestdata("binaries", "thin_v5.sinf")

		_, err := ParseSINF(raw[:len(raw)-1])
		Expect(err).To(MatchError(ErrMalformed))
	})

	It("rejects a credential from another account", func() {
		_, err := WorkKey(wrongCredential(), testSINF())
		Expect(err).To(MatchError(ErrWrongCredential))
	})

	It("detects Apple Arcade licences", func() {
		Expect(testSINF().IsArcade()).To(BeFalse())

		sinf, err := ParseSINF(arcadeSINF())
		Expect(err).NotTo(HaveOccurred())
		Expect(sinf.IsArcade()).To(BeTrue())
	})

	It("requires 16-byte credentials", func() {
		_, err := ParseCredential(make([]byte, 15))
		Expect(err).To(MatchError(ErrMalformed))
	})
})

// arcadeSINF is thin_v5.sinf with its "key " field changed to type 4.
func arcadeSINF() []byte {
	raw := append([]byte(nil), readTestdata("binaries", "thin_v5.sinf")...)
	at := bytes.Index(raw, []byte("key "))
	Expect(at).To(BeNumerically(">", 0))

	raw[at+4] = arcadeKeyType

	return raw
}

// --- IPA ----------------------------------------------------------------------------

type zipEntry struct {
	name string
	data []byte
}

// writeIPA copies base (if any) and appends extra members.
func writeIPA(base string, extra ...zipEntry) string {
	path := filepath.Join(GinkgoT().TempDir(), "input.ipa")
	file, err := os.Create(path)
	Expect(err).NotTo(HaveOccurred())

	writer := zip.NewWriter(file)

	if base != "" {
		reader, err := zip.OpenReader(base)
		Expect(err).NotTo(HaveOccurred())

		for _, member := range reader.File {
			if slices.ContainsFunc(extra, func(e zipEntry) bool { return e.name == member.Name }) {
				continue
			}

			Expect(writer.Copy(member)).To(Succeed())
		}

		Expect(reader.Close()).To(Succeed())
	}

	for _, entry := range extra {
		member, err := writer.Create(entry.name)
		Expect(err).NotTo(HaveOccurred())

		_, err = member.Write(entry.data)
		Expect(err).NotTo(HaveOccurred())
	}

	Expect(writer.Close()).To(Succeed())
	Expect(file.Close()).To(Succeed())

	return path
}

func readZip(path string) map[string][]byte {
	reader, err := zip.OpenReader(path)
	Expect(err).NotTo(HaveOccurred())

	defer reader.Close()

	members := map[string][]byte{}

	for _, file := range reader.File {
		member, err := file.Open()
		Expect(err).NotTo(HaveOccurred())

		data, err := io.ReadAll(member)
		Expect(err).NotTo(HaveOccurred())
		Expect(member.Close()).To(Succeed())

		members[file.Name] = data
	}

	return members
}

func zipMembers(path string) [][2]string {
	reader, err := zip.OpenReader(path)
	Expect(err).NotTo(HaveOccurred())

	defer reader.Close()

	members := make([][2]string, 0, len(reader.File))

	for _, file := range reader.File {
		member, err := file.Open()
		Expect(err).NotTo(HaveOccurred())

		data, err := io.ReadAll(member)
		Expect(err).NotTo(HaveOccurred())
		Expect(member.Close()).To(Succeed())

		members = append(members, [2]string{file.Name, sha256Hex(data)})
	}

	return members
}

var synthetic = filepath.Join("testdata", "synthetic.ipa")

func staticOptions() IPAOptions {
	return IPAOptions{Credential: StaticCredential(testCredential())}
}

var _ = Describe("IPA", func() {
	var output string

	BeforeEach(func() {
		output = filepath.Join(GinkgoT().TempDir(), "out", "decrypted.ipa")
	})

	It("matches decrypt.py member for member", func() {
		var expected struct {
			Members [][2]string `json:"members"`
		}

		readJSON(&expected, "synthetic.expected.json")

		var progress []Progress

		options := staticOptions()
		options.Progress = func(p Progress) { progress = append(progress, p) }

		result, err := IPA(synthetic, output, options)
		Expect(err).NotTo(HaveOccurred())
		Expect(zipMembers(output)).To(Equal(expected.Members))
		Expect(result.Pages).To(Equal(7))
		Expect(result.Targets).To(ConsistOf(
			Target{Binary: "Payload/Foo.app/Foo", SINF: "Payload/Foo.app/SC_Info/Foo.sinf", Records: "Payload/Foo.app/SC_Info/Foo.v5.supf"},
			Target{Binary: "Payload/Foo.app/PlugIns/Ext.appex/Ext", SINF: "Payload/Foo.app/SC_Info/Foo.sinf", Records: "Payload/Foo.app/PlugIns/Ext.appex/SC_Info/Ext.supf"},
		))
		Expect(result.Unverified).To(HaveLen(2), "the oracle samples are unsigned")
		Expect(progress).To(HaveLen(2))
		Expect(progress[1].Index).To(Equal(2))
		Expect(progress[1].Total).To(Equal(2))
	})

	It("keeps member metadata of decrypted binaries", func() {
		_, err := IPA(synthetic, output, staticOptions())
		Expect(err).NotTo(HaveOccurred())

		in, err := zip.OpenReader(synthetic)
		Expect(err).NotTo(HaveOccurred())

		defer in.Close()

		out, err := zip.OpenReader(output)
		Expect(err).NotTo(HaveOccurred())

		defer out.Close()

		for i, file := range in.File {
			Expect(out.File[i].Name).To(Equal(file.Name))
			Expect(out.File[i].Method).To(Equal(file.Method), file.Name)
			Expect(out.File[i].Mode()).To(Equal(file.Mode()), file.Name)
			Expect(out.File[i].Modified.Equal(file.Modified)).To(BeTrue(), file.Name)
		}
	})

	It("decrypts and verifies a Watch binary, preferring SUPF over SUPP", func() {
		w := watchFat(rand.New(rand.NewPCG(15, 16)))
		// Corrupt the SUPP record of the first arm64_32 page: decryption would
		// fail verification if the SUPP were used instead of the SUPF.
		supp := w.suppFile()
		supp[8+w.parsed[1].firstPage()*recordSize] ^= 1

		input := writeIPA(synthetic,
			zipEntry{"Payload/Foo.app/Watch/W.app/W", w.encrypted},
			zipEntry{"Payload/Foo.app/Watch/W.app/SC_Info/W.v5.supf", w.supf},
			zipEntry{"Payload/Foo.app/Watch/W.app/SC_Info/W.v4.supp", supp},
		)

		result, err := IPA(input, output, staticOptions())
		Expect(err).NotTo(HaveOccurred())
		Expect(readZip(output)["Payload/Foo.app/Watch/W.app/W"]).To(Equal(w.plain))
		Expect(result.Unverified).NotTo(ContainElement("Payload/Foo.app/Watch/W.app/W"))
		Expect(result.Targets).To(ContainElement(Target{
			Binary:  "Payload/Foo.app/Watch/W.app/W",
			SINF:    "Payload/Foo.app/SC_Info/Foo.sinf",
			Records: "Payload/Foo.app/Watch/W.app/SC_Info/W.v5.supf",
		}))
	})

	It("falls back to SUPP when there is no SUPF", func() {
		w := watchFat(rand.New(rand.NewPCG(17, 18)))

		input := writeIPA(synthetic,
			zipEntry{"Payload/Foo.app/Watch/W.app/W", w.encrypted},
			zipEntry{"Payload/Foo.app/Watch/W.app/SC_Info/W.v4.supp", w.suppFile()},
		)

		_, err := IPA(input, output, staticOptions())
		Expect(err).NotTo(HaveOccurred())
		Expect(readZip(output)["Payload/Foo.app/Watch/W.app/W"]).To(Equal(w.plain))
	})

	It("passes each SINF to the credential lookup", func() {
		var seen []string

		_, err := IPA(synthetic, output, IPAOptions{
			Credential: func(path string, sinf *SINF) (Credential, error) {
				seen = append(seen, path)
				_, err := sinf.User()

				return testCredential(), err
			},
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(seen).To(Equal([]string{"Payload/Foo.app/SC_Info/Foo.sinf"}))
	})

	It("writes nothing when the credential belongs to another account", func() {
		_, err := IPA(synthetic, output, IPAOptions{Credential: StaticCredential(wrongCredential())})
		Expect(err).To(MatchError(ErrWrongCredential))
		Expect(err.Error()).NotTo(ContainSubstring("Arcade"))
		Expect(output).NotTo(BeAnExistingFile())

		if entries, err := os.ReadDir(filepath.Dir(output)); err == nil {
			Expect(entries).To(BeEmpty(), "temporary files must be removed")
		}
	})

	It("explains Arcade licences when the credential does not fit", func() {
		// The synthetic SINF unwraps with the test credential, so a different
		// credential stands in for "the regular credential of an Arcade app".
		input := writeIPA(synthetic, zipEntry{"Payload/Foo.app/SC_Info/Foo.sinf", arcadeSINF()})

		_, err := IPA(input, output, IPAOptions{Credential: StaticCredential(wrongCredential())})
		Expect(err).To(MatchError(ErrWrongCredential))
		Expect(err.Error()).To(ContainSubstring("Apple Arcade"))
	})

	It("stops when the credential lookup fails", func() {
		lookupErr := errors.New("no credential for this account")

		_, err := IPA(synthetic, output, IPAOptions{
			Credential: func(string, *SINF) (Credential, error) { return Credential{}, lookupErr },
		})
		Expect(err).To(MatchError(lookupErr))
		Expect(output).NotTo(BeAnExistingFile())
	})

	It("leaves nothing behind when cancelled", func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		options := staticOptions()
		options.Context = ctx

		_, err := IPA(synthetic, output, options)
		Expect(err).To(MatchError(context.Canceled))
		Expect(output).NotTo(BeAnExistingFile())

		entries, err := os.ReadDir(filepath.Dir(output))
		Expect(err).NotTo(HaveOccurred())
		Expect(entries).To(BeEmpty())
	})

	It("never overwrites an existing output", func() {
		Expect(os.MkdirAll(filepath.Dir(output), 0o755)).To(Succeed())
		Expect(os.WriteFile(output, []byte("keep me"), 0o600)).To(Succeed())

		_, err := IPA(synthetic, output, staticOptions())
		Expect(err).To(HaveOccurred())
		Expect(os.ReadFile(output)).To(Equal([]byte("keep me")))
	})

	It("reports an IPA with nothing to decrypt", func() {
		_, err := IPA(writeIPA("", zipEntry{"Payload/Foo.app/Info.plist", nil}), output, staticOptions())
		Expect(err).To(MatchError(ErrUnsupported))
		Expect(output).NotTo(BeAnExistingFile())
	})

	It("fails on a SUPF whose binary is not Mach-O", func() {
		input := writeIPA(synthetic,
			zipEntry{"Payload/Foo.app/Data/Blob", []byte("not a binary at all")},
			zipEntry{"Payload/Foo.app/Data/SC_Info/Blob.supf", readTestdata("binaries", "thin_v5.supf")},
		)

		_, err := IPA(input, output, staticOptions())
		Expect(err).To(MatchError(ErrUnsupported))
		Expect(err.Error()).To(ContainSubstring("Blob"))
	})
})

var _ = Describe("IPA with slices that cannot be decrypted", func() {
	x86 := func() []byte {
		thin, _ := buildThin(rand.New(rand.NewPCG(19, 20)), sliceSpec{cpuType: cpuTypeX86_64, cpuSubtype: 3, is64: true, cryptOff: 0x4000, pages: 1})

		return thin
	}

	leftoverInput := func() string {
		return writeIPA(synthetic,
			zipEntry{"Payload/Foo.app/Fat/Fat", readTestdata("binaries", "fat32_v3.bin")},
			zipEntry{"Payload/Foo.app/Fat/SC_Info/Fat.supf", readTestdata("binaries", "fat32_v3.supf")},
			zipEntry{"Payload/Foo.app/Hidden/Hidden", readTestdata("binaries", "thin_v5.bin")},
			zipEntry{"Payload/Foo.app/Sim/Sim", x86()},
			zipEntry{"Payload/Foo.app/Sim/SC_Info/Sim.supf", readTestdata("binaries", "thin_v5.supf")},
		)
	}

	expectedLeftovers := []Leftover{
		{Member: "Payload/Foo.app/Fat/Fat", CPU: "x86_64", CPUSubtype: 3, Reason: "CPU type not supported"},
		{Member: "Payload/Foo.app/Hidden/Hidden", CPU: "arm64", CPUSubtype: 0, Reason: "no SUPF or SUPP in SC_Info"},
		{Member: "Payload/Foo.app/Sim/Sim", CPU: "x86_64", CPUSubtype: 3, Reason: "CPU type not supported"},
	}

	var output string

	BeforeEach(func() {
		output = filepath.Join(GinkgoT().TempDir(), "decrypted.ipa")
	})

	It("refuses by default and lists every leftover", func() {
		_, err := IPA(leftoverInput(), output, staticOptions())
		Expect(err).To(MatchError(ErrIncomplete))

		var incomplete *IncompleteError
		Expect(errors.As(err, &incomplete)).To(BeTrue())
		Expect(incomplete.Leftovers).To(Equal(expectedLeftovers))
		Expect(output).NotTo(BeAnExistingFile())
	})

	It("writes the output and reports leftovers when allowed", func() {
		options := staticOptions()
		options.AllowEncryptedLeftovers = true

		result, err := IPA(leftoverInput(), output, options)
		Expect(err).NotTo(HaveOccurred())
		Expect(result.Leftovers).To(Equal(expectedLeftovers))
		Expect(result.Targets).To(HaveLen(3))

		members := readZip(output)
		// The FAT binary's arm64 slices are decrypted and its x86_64 slice is
		// left as is, exactly like the oracle's output for fat32_v3.
		Expect(sha256Hex(members["Payload/Foo.app/Fat/Fat"])).To(Equal(expectedBinaries()["fat32_v3"].SHA256))
		Expect(members["Payload/Foo.app/Hidden/Hidden"]).To(Equal(readTestdata("binaries", "thin_v5.bin")))
	})
})

// Real apps, for local use only. Downloads stay out of the repository.
//
//	FOULPLAY_ORACLE_IPA=enc.ipa FOULPLAY_ORACLE_CREDENTIAL=credential.bin \
//	FOULPLAY_ORACLE_EXPECTED=decrypt.py-output.ipa go test ./pkg/fairplay/decrypt/
//
// decrypt.py only decrypts arm64; slices it leaves encrypted that this package
// decrypts must instead pass the code-signature check.
var _ = Describe("real IPA against decrypt.py", func() {
	It("matches slice for slice and verifies every binary", func() {
		input := os.Getenv("FOULPLAY_ORACLE_IPA")
		credentialPath := os.Getenv("FOULPLAY_ORACLE_CREDENTIAL")
		expectedPath := os.Getenv("FOULPLAY_ORACLE_EXPECTED")

		if input == "" || credentialPath == "" || expectedPath == "" {
			Skip("set FOULPLAY_ORACLE_IPA, FOULPLAY_ORACLE_CREDENTIAL and FOULPLAY_ORACLE_EXPECTED")
		}

		raw, err := os.ReadFile(credentialPath)
		Expect(err).NotTo(HaveOccurred())

		credential, err := ParseCredential(raw)
		Expect(err).NotTo(HaveOccurred())

		output := filepath.Join(GinkgoT().TempDir(), "decrypted.ipa")
		result, err := IPA(input, output, IPAOptions{Credential: StaticCredential(credential), AllowEncryptedLeftovers: true})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.Unverified).To(BeEmpty())

		got, want := readZip(output), readZip(expectedPath)
		Expect(got).To(HaveLen(len(want)))

		extra := 0

		for name, wantData := range want {
			gotData := got[name]
			if bytes.Equal(gotData, wantData) {
				continue
			}

			extra += compareBeyondOracle(name, gotData, wantData)
		}

		GinkgoWriter.Printf("targets=%d pages=%d leftovers=%d slices-beyond-decrypt.py=%d\n", len(result.Targets), result.Pages, len(result.Leftovers), extra)

		for _, leftover := range result.Leftovers {
			GinkgoWriter.Printf("  leftover %s\n", leftover)
		}

		suppMatchesSUPF(input, output, credential)
	})
})

// compareBeyondOracle accepts a member that differs from decrypt.py's output
// only in slices decrypt.py left encrypted (and IPA verified). It returns how
// many such slices it found.
func compareBeyondOracle(name string, got, want []byte) int {
	Expect(got).To(HaveLen(len(want)), name)

	wantSlices, err := MachOSlices(want)
	Expect(err).NotTo(HaveOccurred(), name)

	gotSlices, err := MachOSlices(got)
	Expect(err).NotTo(HaveOccurred(), name)

	covered := 0
	extra := 0

	for i, slice := range wantSlices {
		region := func(b []byte) []byte { return b[slice.Offset : slice.Offset+slice.Size] }

		if slice.Encrypted() && !gotSlices[i].Encrypted() {
			extra++
		} else {
			Expect(region(got)).To(Equal(region(want)), "%s %s", name, slice.CPU())
		}

		covered += slice.Size
	}

	Expect(extra).To(BeNumerically(">", 0), "%s differs outside the slices decrypt.py skipped", name)
	Expect(got[:wantSlices[0].Offset]).To(Equal(want[:wantSlices[0].Offset]), name)

	return extra
}

// suppMatchesSUPF decrypts every target again using its SUPP file instead of
// its SUPF and expects identical bytes.
func suppMatchesSUPF(input, output string, credential Credential) {
	in, out := readZip(input), readZip(output)
	checked := 0

	for name := range in {
		if !strings.HasSuffix(name, ".v4.supp") {
			continue
		}

		binaryPath := strings.Replace(strings.TrimSuffix(name, ".v4.supp"), "/SC_Info/", "/", 1)
		bundle := binaryPath[:strings.LastIndex(binaryPath, "/")]

		sinfPath, ok := enclosingAppSINF(sortedKeys(in), bundle)
		Expect(ok).To(BeTrue(), name)

		sinf, err := ParseSINF(in[sinfPath])
		Expect(err).NotTo(HaveOccurred())

		workKey, err := WorkKey(credential, sinf)
		Expect(err).NotTo(HaveOccurred())

		decrypted, _, err := Binary(in[binaryPath], recordFile(name, in[name]), workKey)
		Expect(err).NotTo(HaveOccurred(), name)
		Expect(decrypted).To(Equal(out[binaryPath]), "SUPP and SUPF disagree for %s", binaryPath)

		checked++
	}

	GinkgoWriter.Printf("SUPP cross-checked binaries=%d\n", checked)
}

func sortedKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}

	slices.Sort(keys)

	return keys
}
