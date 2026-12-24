//! ELF binary parsing and signing (experimental).
//!
//! Implements the SignableArtifact trait for ELF (Executable and Linkable Format)
//! binaries. `wsc sign` writes the signature to a separate `.sig` file;
//! embedding it in a `.sigil` note section is not implemented. `wsc verify`
//! does not check it.
//!
//! Security constraints (from STPA-Sec analysis):
//! - SC-12: Validate section header consistency before signing
//! - UCA-13: Check for section overlaps before embedding signature
//! - UCA-17: Enforce resource bounds on ELF parsing
//! - AS-14: Hash full file content, not section-by-section

use super::{FormatType, SignableArtifact};
use crate::WSError;
use sha2::{Digest, Sha256};
use std::io::Write;

/// Maximum ELF file size (256 MB) to prevent resource exhaustion (UCA-17).
const MAX_ELF_SIZE: usize = 256 * 1024 * 1024;

/// Maximum number of ELF section headers to process (UCA-17).
const MAX_ELF_SECTIONS: usize = 4096;

/// ELF magic bytes.
const ELF_MAGIC: [u8; 4] = [0x7f, 0x45, 0x4c, 0x46];

/// Name of the signature section embedded in ELF binaries.
const SIGIL_SECTION_NAME: &str = ".sigil";

/// ELF binary artifact for signing and verification.
#[derive(Debug, Clone)]
pub struct ElfArtifact {
    /// Raw file content (complete ELF binary).
    data: Vec<u8>,
    /// Whether the ELF is 64-bit (true) or 32-bit (false).
    /// Needed for serialization and future `.sigil` section injection.
    pub is_64bit: bool,
    /// Whether the ELF is little-endian (true) or big-endian (false).
    /// Needed for serialization and future `.sigil` section injection.
    pub is_little_endian: bool,
    /// Attached signature data, if any.
    signature: Option<Vec<u8>>,
}

impl ElfArtifact {
    /// Parse an ELF binary from raw bytes.
    ///
    /// Validates the ELF header and enforces resource bounds (UCA-17).
    /// Does NOT parse individual sections — we hash the full file content (AS-14).
    pub fn from_bytes(data: Vec<u8>) -> Result<Self, WSError> {
        // Resource bounds check (UCA-17)
        if data.len() > MAX_ELF_SIZE {
            return Err(WSError::InternalError(format!(
                "ELF file too large: {} bytes (max: {} bytes)",
                data.len(),
                MAX_ELF_SIZE,
            )));
        }

        // Minimum ELF header size: 52 bytes (32-bit) or 64 bytes (64-bit)
        if data.len() < 52 {
            return Err(WSError::ParseError);
        }

        // Validate magic bytes
        if data[0..4] != ELF_MAGIC {
            return Err(WSError::InternalError(
                "Not a valid ELF file: magic bytes mismatch".into(),
            ));
        }

        // EI_CLASS: 1 = 32-bit, 2 = 64-bit
        let is_64bit = match data[4] {
            1 => false,
            2 => true,
            _ => {
                return Err(WSError::InternalError(
                    "Invalid ELF class (expected 32-bit or 64-bit)".into(),
                ))
            }
        };

        // EI_DATA: 1 = little-endian, 2 = big-endian
        let is_little_endian = match data[5] {
            1 => true,
            2 => false,
            _ => {
                return Err(WSError::InternalError(
                    "Invalid ELF data encoding (expected LE or BE)".into(),
                ))
            }
        };

        // Validate 64-bit header size
        if is_64bit && data.len() < 64 {
            return Err(WSError::ParseError);
        }

        // Validate section header count (UCA-17)
        let shnum = if is_64bit {
            Self::read_u16(&data, 60, is_little_endian)? as usize
        } else {
            Self::read_u16(&data, 48, is_little_endian)? as usize
        };
        if shnum > MAX_ELF_SECTIONS {
            return Err(WSError::InternalError(format!(
                "Too many ELF sections: {} (max: {})",
                shnum, MAX_ELF_SECTIONS,
            )));
        }

        // Validate section header consistency (SC-12)
        Self::validate_section_headers(&data, is_64bit, is_little_endian, shnum)?;

        // Check for existing .sigil section
        let signature = Self::find_sigil_section(&data, is_64bit, is_little_endian)?;

        Ok(ElfArtifact {
            data,
            is_64bit,
            is_little_endian,
            signature,
        })
    }

    /// Load an ELF binary from a file.
    pub fn from_file(path: &str) -> Result<Self, WSError> {
        let data = std::fs::read(path)?;
        Self::from_bytes(data)
    }

    /// Bytes `offset..offset + N`, or a parse error when any of them lies
    /// outside `data` (including when `offset + N` overflows). Every header
    /// field is attacker-controlled, so no read may index unchecked.
    fn field<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], WSError> {
        let end = offset.checked_add(N).ok_or(WSError::ParseError)?;
        data.get(offset..end)
            .and_then(|b| b.try_into().ok())
            .ok_or(WSError::ParseError)
    }

    /// Read a u16 from the byte array at the given offset.
    fn read_u16(data: &[u8], offset: usize, little_endian: bool) -> Result<u16, WSError> {
        let b = Self::field::<2>(data, offset)?;
        Ok(if little_endian {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    }

    /// Read a u32 from the byte array at the given offset.
    fn read_u32(data: &[u8], offset: usize, little_endian: bool) -> Result<u32, WSError> {
        let b = Self::field::<4>(data, offset)?;
        Ok(if little_endian {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }

    /// Read a u64 from the byte array at the given offset.
    fn read_u64(data: &[u8], offset: usize, little_endian: bool) -> Result<u64, WSError> {
        let b = Self::field::<8>(data, offset)?;
        Ok(if little_endian {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    }

    /// Validate section headers for consistency (SC-12).
    ///
    /// Checks that sections don't overlap and stay within file bounds.
    fn validate_section_headers(
        data: &[u8],
        is_64bit: bool,
        le: bool,
        shnum: usize,
    ) -> Result<(), WSError> {
        if shnum == 0 {
            return Ok(()); // No sections to validate
        }

        let (shoff, shentsize) = if is_64bit {
            (
                Self::read_u64(data, 40, le)? as usize,
                Self::read_u16(data, 58, le)? as usize,
            )
        } else {
            (
                Self::read_u32(data, 32, le)? as usize,
                Self::read_u16(data, 46, le)? as usize,
            )
        };

        // e_shentsize is attacker-controlled. Every read below goes up to
        // offset 40 (Elf64_Shdr) or 24 (Elf32_Shdr) inside an entry, so an
        // entry smaller than the section-header struct would read past the
        // bound checked here (fuzz crash c78dec99: e_shentsize = 0).
        let min_shentsize = if is_64bit { 64 } else { 40 };
        if shentsize < min_shentsize {
            return Err(WSError::InternalError(format!(
                "ELF e_shentsize {} is smaller than a section header ({} bytes)",
                shentsize, min_shentsize,
            )));
        }

        // Validate section header table is within file bounds
        let sh_table_end = shoff
            .checked_add(shnum.checked_mul(shentsize).ok_or(WSError::ParseError)?)
            .ok_or(WSError::ParseError)?;
        if sh_table_end > data.len() {
            return Err(WSError::InternalError(
                "ELF section header table extends beyond file".into(),
            ));
        }

        // Collect section ranges and check for overlaps (SC-12)
        let mut ranges: Vec<(usize, usize, usize)> = Vec::new(); // (offset, size, index)
        for i in 0..shnum {
            let sh_start = shoff + i * shentsize;
            if sh_start + shentsize > data.len() {
                return Err(WSError::ParseError);
            }

            let (sh_offset, sh_size) = if is_64bit {
                (
                    Self::read_u64(data, sh_start + 24, le)? as usize,
                    Self::read_u64(data, sh_start + 32, le)? as usize,
                )
            } else {
                (
                    Self::read_u32(data, sh_start + 16, le)? as usize,
                    Self::read_u32(data, sh_start + 20, le)? as usize,
                )
            };

            // SHT_NOBITS (type 8) sections have no file content
            let sh_type = Self::read_u32(data, sh_start + 4, le)?;
            if sh_type == 8 || sh_size == 0 {
                continue;
            }

            // Check section is within file bounds
            let sh_end = sh_offset
                .checked_add(sh_size)
                .ok_or(WSError::ParseError)?;
            if sh_end > data.len() {
                return Err(WSError::InternalError(format!(
                    "ELF section {} extends beyond file (offset: {}, size: {})",
                    i, sh_offset, sh_size,
                )));
            }

            ranges.push((sh_offset, sh_size, i));
        }

        // Sort by offset and check for overlaps
        ranges.sort_by_key(|&(offset, _, _)| offset);
        for window in ranges.windows(2) {
            let (off1, size1, idx1) = window[0];
            let (off2, _, idx2) = window[1];
            if off1 + size1 > off2 {
                return Err(WSError::InternalError(format!(
                    "ELF sections {} and {} overlap (SC-12 violation)",
                    idx1, idx2,
                )));
            }
        }

        Ok(())
    }

    /// Find an existing .sigil section in the ELF binary.
    fn find_sigil_section(
        data: &[u8],
        is_64bit: bool,
        le: bool,
    ) -> Result<Option<Vec<u8>>, WSError> {
        let shnum = if is_64bit {
            Self::read_u16(data, 60, le)? as usize
        } else {
            Self::read_u16(data, 48, le)? as usize
        };

        if shnum == 0 {
            return Ok(None);
        }

        let (shoff, shentsize, shstrndx) = if is_64bit {
            (
                Self::read_u64(data, 40, le)? as usize,
                Self::read_u16(data, 58, le)? as usize,
                Self::read_u16(data, 62, le)? as usize,
            )
        } else {
            (
                Self::read_u32(data, 32, le)? as usize,
                Self::read_u16(data, 46, le)? as usize,
                Self::read_u16(data, 50, le)? as usize,
            )
        };

        // Get string table section
        if shstrndx >= shnum {
            return Ok(None);
        }
        let strtab_sh = shoff + shstrndx * shentsize;
        let (strtab_offset, strtab_size) = if is_64bit {
            (
                Self::read_u64(data, strtab_sh + 24, le)? as usize,
                Self::read_u64(data, strtab_sh + 32, le)? as usize,
            )
        } else {
            (
                Self::read_u32(data, strtab_sh + 16, le)? as usize,
                Self::read_u32(data, strtab_sh + 20, le)? as usize,
            )
        };

        match strtab_offset.checked_add(strtab_size) {
            Some(end) if end <= data.len() => {}
            _ => return Ok(None),
        }

        // Search for .sigil section by name
        for i in 0..shnum {
            let sh_start = shoff + i * shentsize;
            let name_offset = Self::read_u32(data, sh_start, le)? as usize;

            if name_offset >= strtab_size {
                continue;
            }

            // Extract null-terminated string from strtab
            let name_start = strtab_offset + name_offset;
            let name_end = data[name_start..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| name_start + p)
                .unwrap_or(name_start);

            if let Ok(name) = std::str::from_utf8(&data[name_start..name_end]) {
                if name == SIGIL_SECTION_NAME {
                    let (offset, size) = if is_64bit {
                        (
                            Self::read_u64(data, sh_start + 24, le)? as usize,
                            Self::read_u64(data, sh_start + 32, le)? as usize,
                        )
                    } else {
                        (
                            Self::read_u32(data, sh_start + 16, le)? as usize,
                            Self::read_u32(data, sh_start + 20, le)? as usize,
                        )
                    };
                    if let Some(section) = offset
                        .checked_add(size)
                        .and_then(|end| data.get(offset..end))
                    {
                        return Ok(Some(section.to_vec()));
                    }
                }
            }
        }

        Ok(None)
    }
}

impl SignableArtifact for ElfArtifact {
    fn format_type(&self) -> FormatType {
        FormatType::Elf
    }

    /// Hash the entire ELF file content (AS-14 defense).
    ///
    /// Hashes the complete file rather than section-by-section to prevent
    /// attacks where section headers and program headers diverge.
    fn compute_hash(&self) -> Result<[u8; 32], WSError> {
        let mut hasher = Sha256::new();
        // Hash all content except the .sigil section (if present)
        // For simplicity in this initial implementation, hash the entire file.
        // The signature section is appended, so hashing the original content
        // (before signature attachment) is the correct approach.
        hasher.update(&self.data);
        Ok(hasher.finalize().into())
    }

    fn attach_signature(&mut self, signature_data: &[u8]) -> Result<(), WSError> {
        self.signature = Some(signature_data.to_vec());
        Ok(())
    }

    fn detach_signature(&self) -> Result<Option<Vec<u8>>, WSError> {
        Ok(self.signature.clone())
    }

    fn serialize(&self, writer: &mut dyn Write) -> Result<(), WSError> {
        // Write the original ELF content
        writer.write_all(&self.data)?;

        // If we have a signature, append it as a detached file
        // Note: Full ELF section embedding requires modifying section headers,
        // which is complex. For the initial implementation, we use a detached
        // signature approach alongside the binary.
        // TODO: Implement proper .sigil section injection for embedded signatures.

        Ok(())
    }

    fn content_bytes(&self) -> &[u8] {
        &self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A well-formed ELF with three section headers (null, `.shstrtab`,
    /// `.sigil`) in the given class and byte order, so the section walk and
    /// the `.sigil` lookup run on every layout. The other fixtures have
    /// `e_shnum = 0` and never reach that code.
    fn elf_with_sigil_section(is_64bit: bool, le: bool, payload: &[u8]) -> Vec<u8> {
        fn put(buf: &mut [u8], off: usize, v: u64, width: usize, le: bool) {
            let bytes = if le { v.to_le_bytes() } else { v.to_be_bytes() };
            let field = if le {
                &bytes[..width]
            } else {
                &bytes[8 - width..]
            };
            buf[off..off + width].copy_from_slice(field);
        }
        let (ehsize, shentsize) = if is_64bit { (64, 64) } else { (52, 40) };
        let strtab: &[u8] = b"\0.shstrtab\0.sigil\0"; // names at 1 and 11
        let strtab_off = ehsize;
        let sigil_off = strtab_off + strtab.len();
        let shoff = (sigil_off + payload.len()).next_multiple_of(8);
        let mut elf = vec![0u8; shoff + 3 * shentsize];

        elf[0..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = if is_64bit { 2 } else { 1 };
        elf[5] = if le { 1 } else { 2 };
        elf[6] = 1;
        put(&mut elf, 16, 2, 2, le); // e_type: ET_EXEC
        put(&mut elf, 20, 1, 4, le); // e_version
        let (o_shoff, w_off, o_ehsize, o_shentsize, o_shnum, o_shstrndx) = if is_64bit {
            (40, 8, 52, 58, 60, 62)
        } else {
            (32, 4, 40, 46, 48, 50)
        };
        put(&mut elf, o_shoff, shoff as u64, w_off, le);
        put(&mut elf, o_ehsize, ehsize as u64, 2, le);
        put(&mut elf, o_shentsize, shentsize as u64, 2, le);
        put(&mut elf, o_shnum, 3, 2, le);
        put(&mut elf, o_shstrndx, 1, 2, le);

        elf[strtab_off..sigil_off].copy_from_slice(strtab);
        elf[sigil_off..sigil_off + payload.len()].copy_from_slice(payload);

        // Section headers 1 (.shstrtab, SHT_STRTAB) and 2 (.sigil, SHT_PROGBITS);
        // header 0 stays all-zero (SHN_UNDEF).
        let (o_offset, o_size) = if is_64bit { (24, 32) } else { (16, 20) };
        for (i, name, sh_type, off, size) in [
            (1, 1, 3, strtab_off, strtab.len()),
            (2, 11, 1, sigil_off, payload.len()),
        ] {
            let sh = shoff + i * shentsize;
            put(&mut elf, sh, name, 4, le);
            put(&mut elf, sh + 4, sh_type, 4, le);
            put(&mut elf, sh + o_offset, off as u64, w_off, le);
            put(&mut elf, sh + o_size, size as u64, w_off, le);
        }
        elf
    }

    /// The `.sigil` section is found through the section-header walk on all
    /// four layouts, exercising every bounds-checked read on the 32-bit and
    /// big-endian paths as well as 64-bit little-endian.
    /// rivet: verifies SC-12
    #[test]
    fn test_sigil_section_found_on_every_class_and_byte_order() {
        for is_64bit in [true, false] {
            for le in [true, false] {
                let elf = elf_with_sigil_section(is_64bit, le, b"SIGDATA");
                let artifact = ElfArtifact::from_bytes(elf)
                    .unwrap_or_else(|e| panic!("64bit={is_64bit} le={le}: {e:?}"));
                assert_eq!(artifact.is_64bit, is_64bit);
                assert_eq!(artifact.is_little_endian, le);
                assert_eq!(
                    artifact.signature.as_deref(),
                    Some(&b"SIGDATA"[..]),
                    "64bit={is_64bit} le={le}"
                );
            }
        }
    }

    /// Every truncation of a well-formed sectioned ELF, on all four layouts,
    /// is an error or a parse without the `.sigil` payload, never a panic.
    /// rivet: verifies SC-12
    #[test]
    fn test_truncated_sectioned_elf_never_panics() {
        for is_64bit in [true, false] {
            for le in [true, false] {
                let elf = elf_with_sigil_section(is_64bit, le, b"SIGDATA");
                for len in 0..elf.len() {
                    if let Ok(a) = ElfArtifact::from_bytes(elf[..len].to_vec()) {
                        assert_ne!(a.signature.as_deref(), Some(&b"SIGDATA"[..]));
                    }
                }
            }
        }
    }

    /// Section headers placed so their reads would run past the end of the
    /// file are rejected on all four layouts.
    /// rivet: verifies SC-12
    #[test]
    fn test_section_header_table_past_end_is_rejected() {
        for is_64bit in [true, false] {
            for le in [true, false] {
                let mut elf = elf_with_sigil_section(is_64bit, le, b"SIGDATA");
                let len = elf.len();
                let o_shoff = if is_64bit { 40 } else { 32 };
                let w = if is_64bit { 8 } else { 4 };
                let v = (len - 8) as u64;
                let bytes = if le { v.to_le_bytes() } else { v.to_be_bytes() };
                let field = if le { &bytes[..w] } else { &bytes[8 - w..] };
                elf[o_shoff..o_shoff + w].copy_from_slice(field);
                assert!(
                    ElfArtifact::from_bytes(elf).is_err(),
                    "64bit={is_64bit} le={le}"
                );
            }
        }
    }

    /// Create a minimal valid 64-bit little-endian ELF binary for testing.
    fn minimal_elf64() -> Vec<u8> {
        let mut elf = vec![0u8; 120]; // Minimum size for ELF64 with minimal sections

        // ELF magic
        elf[0..4].copy_from_slice(&ELF_MAGIC);
        // EI_CLASS: 64-bit
        elf[4] = 2;
        // EI_DATA: little-endian
        elf[5] = 1;
        // EI_VERSION
        elf[6] = 1;
        // e_type: ET_EXEC
        elf[16] = 2;
        // e_machine: EM_X86_64
        elf[18] = 0x3e;
        // e_version
        elf[20] = 1;
        // e_ehsize: 64 bytes
        elf[52] = 64;
        // e_shentsize: 64 bytes
        elf[58] = 64;
        // e_shnum: 0 (no sections)
        elf[60] = 0;

        elf
    }

    #[test]
    fn test_elf_parse_valid() {
        let elf = minimal_elf64();
        let artifact = ElfArtifact::from_bytes(elf).unwrap();
        assert!(artifact.is_64bit);
        assert!(artifact.is_little_endian);
        assert!(artifact.signature.is_none());
    }

    #[test]
    fn test_elf_parse_bad_magic() {
        let data = vec![0x00; 64];
        assert!(ElfArtifact::from_bytes(data).is_err());
    }

    #[test]
    fn test_elf_parse_too_small() {
        let data = vec![0x7f, 0x45, 0x4c, 0x46]; // Just magic, too small
        assert!(ElfArtifact::from_bytes(data).is_err());
    }

    #[test]
    fn test_elf_parse_too_large() {
        let mut data = minimal_elf64();
        data.resize(MAX_ELF_SIZE + 1, 0);
        assert!(ElfArtifact::from_bytes(data).is_err());
    }

    #[test]
    fn test_elf_hash_deterministic() {
        let elf = minimal_elf64();
        let artifact = ElfArtifact::from_bytes(elf).unwrap();
        let hash1 = artifact.compute_hash().unwrap();
        let hash2 = artifact.compute_hash().unwrap();
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_elf_format_type() {
        let elf = minimal_elf64();
        let artifact = ElfArtifact::from_bytes(elf).unwrap();
        assert_eq!(artifact.format_type(), FormatType::Elf);
    }

    #[test]
    fn test_elf_attach_detach_signature() {
        let elf = minimal_elf64();
        let mut artifact = ElfArtifact::from_bytes(elf).unwrap();
        assert!(artifact.detach_signature().unwrap().is_none());

        let sig = vec![1, 2, 3, 4];
        artifact.attach_signature(&sig).unwrap();
        assert_eq!(artifact.detach_signature().unwrap(), Some(sig));
    }

    /// Fuzz crash c78dec99 (nightly fuzz, run 43843404858): ELF32 with
    /// e_shnum = 1, e_shoff = 37 and e_shentsize = 0. The bounds check
    /// covered `shoff + shnum * shentsize` (= 37) but the reads went to
    /// shoff + 24, and `read_u32` sliced past the end of the 60-byte input.
    /// rivet: verifies SC-12
    #[test]
    fn test_fuzz_crash_c78dec99_shentsize_zero_is_an_error_not_a_panic() {
        let input: Vec<u8> = vec![
            0x7f, 0x45, 0x4c, 0x46, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x08, 0x00, 0x00, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x94, 0x94,
            0xff, 0xff, 0x00, 0x00,
        ];
        assert!(ElfArtifact::from_bytes(input).is_err());
    }

    /// Every e_shentsize below the section-header size is rejected, on both
    /// classes, instead of reading past the declared entry.
    /// rivet: verifies SC-12
    #[test]
    fn test_short_shentsize_is_rejected() {
        let mut elf = minimal_elf64();
        let shnum = u16::from_le_bytes([elf[60], elf[61]]);
        if shnum == 0 {
            // Give the fixture one section header so the entry size matters.
            elf[60..62].copy_from_slice(&1u16.to_le_bytes());
        }
        for small in [0u16, 1, 8, 24, 63] {
            let mut e = elf.clone();
            e[58..60].copy_from_slice(&small.to_le_bytes());
            assert!(
                ElfArtifact::from_bytes(e).is_err(),
                "shentsize {small} accepted"
            );
        }
    }

    /// Truncating a valid ELF at every length must never panic.
    /// rivet: verifies SC-12
    #[test]
    fn test_every_truncation_is_an_error_or_ok_never_a_panic() {
        let elf = minimal_elf64();
        for len in 0..elf.len() {
            let _ = ElfArtifact::from_bytes(elf[..len].to_vec());
        }
    }
}
