// Package decrypt removes FairPlay encryption from App Store binaries offline.
//
// It started as a port of fairplay-decrypt's core.py and decrypt.py, which
// remain the oracle for everything they support (testdata/gen_vectors.py).
//
// Decrypting one binary takes three files from the app package and one
// account-bound secret:
//
//   - the Mach-O binary, whose LC_ENCRYPTION_INFO(_64) command names the
//     encrypted page range of each slice;
//   - the SINF (SC_Info/<name>.sinf), whose priv record holds the app's work
//     key wrapped under the account credential;
//   - a record file with one 32-byte record per encrypted page (a 16-byte
//     wrapped page secret and a 16-byte CBC IV): SUPF (<name>.supf,
//     <name>.v5.supf), looked up per architecture, or SUPP (<name>.supp,
//     <name>.v4.supp), indexed by absolute file page;
//   - the 16-byte account credential (see package retrieve). Apple Arcade
//     apps need the account's separate Arcade credential.
//
// The steps are:
//
//  1. Work key: AES-128-CBC-decrypt the SINF priv record with key
//     credential XOR "0"*16 and IV MD5(name || iviv). Bytes 24..40 of the
//     plaintext are the work key; the "itun", "key " and "iviv" markers reject
//     a credential from another account before anything is written.
//  2. Page key: AES-128-ECB-encrypt three blocks built from the page record
//     and the absolute page index under the work key, and fold them together
//     with the finish mixing function.
//  3. Page: AES-128-CBC-decrypt the 4096-byte page with the page key and the
//     record IV, then set the slice's cryptid to 0.
//  4. Verify: compare every decrypted code page with the pre-encryption hash
//     in the slice's CodeDirectory (version 0x20500 and later). A mismatch
//     fails the whole run; a signature without that table is reported as
//     unverified.
//
// The scheme is the same for arm64, arm64_32 (Apple Watch) and arm slices;
// only the Mach-O header and the SUPF lookup differ. Other CPU types are
// reported, never guessed at.
//
// Differences from decrypt.py: IPA decrypts arm64_32 and arm slices too,
// accepts SUPP when there is no SUPF, verifies the plaintext, and refuses to
// write an IPA that would keep any encrypted slice (IncompleteError) unless
// IPAOptions.AllowEncryptedLeftovers is set.
package decrypt
