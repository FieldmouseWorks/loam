//! Deterministic newc (`070701`) CPIO builder shared by host initrd packing
//! (`crates/loam`) and disposable KVM base-closure packing (`crates/loam-agent`).

use std::collections::BTreeMap;

use anyhow::{Result, ensure};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpioEntry {
    Dir { mode: u32 },
    File { mode: u32, data: Vec<u8> },
    Symlink { target: String },
}

#[derive(Debug, Default, Clone)]
pub struct CpioBuilder {
    entries: BTreeMap<String, CpioEntry>,
}

impl CpioBuilder {
    pub fn add_dir(&mut self, path: &str, mode: u32) -> Result<()> {
        let norm = normalize_cpio_path(path)?;
        self.ensure_parents(&norm);
        self.entries.insert(
            norm,
            CpioEntry::Dir {
                mode: mode & 0o7777,
            },
        );
        Ok(())
    }

    pub fn add_file(&mut self, path: &str, mode: u32, data: Vec<u8>) -> Result<()> {
        let norm = normalize_cpio_path(path)?;
        self.ensure_parents(&norm);
        self.entries.insert(
            norm,
            CpioEntry::File {
                mode: mode & 0o7777,
                data,
            },
        );
        Ok(())
    }

    pub fn add_symlink(&mut self, path: &str, target: &str) -> Result<()> {
        let norm = normalize_cpio_path(path)?;
        ensure!(!target.is_empty(), "empty symlink target for {norm}");
        self.ensure_parents(&norm);
        self.entries.insert(
            norm,
            CpioEntry::Symlink {
                target: target.to_string(),
            },
        );
        Ok(())
    }

    pub fn add_entry(&mut self, path: &str, entry: &CpioEntry) -> Result<()> {
        match entry {
            CpioEntry::Dir { mode } => self.add_dir(path, *mode),
            CpioEntry::File { mode, data } => self.add_file(path, *mode, data.clone()),
            CpioEntry::Symlink { target } => self.add_symlink(path, target),
        }
    }

    pub fn contains_path(&self, path: &str) -> bool {
        normalize_cpio_path(path)
            .map(|norm| self.entries.contains_key(&norm))
            .unwrap_or(false)
    }

    fn ensure_parents(&mut self, norm_path: &str) {
        let mut cursor = norm_path;
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            self.entries
                .entry(parent.to_string())
                .or_insert(CpioEntry::Dir { mode: 0o755 });
            cursor = parent;
        }
    }

    pub fn build(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (ino, (name, entry)) in (1_u32..).zip(self.entries.iter()) {
            match entry {
                CpioEntry::Dir { mode } => {
                    write_cpio_record(&mut out, ino, 0o040000 | mode, 2, name, &[]);
                }
                CpioEntry::File { mode, data } => {
                    write_cpio_record(&mut out, ino, 0o100000 | mode, 1, name, data);
                }
                CpioEntry::Symlink { target } => {
                    write_cpio_record(&mut out, ino, 0o120777, 1, name, target.as_bytes());
                }
            }
        }
        write_cpio_record(&mut out, 0, 0, 1, "TRAILER!!!", &[]);
        out
    }
}

/// Concatenates two or more valid newc CPIO byte streams into one Linux
/// initramfs archive (4-byte aligned between concatenated archives, per
/// Linux `Documentation/driver-api/early-userspace/buffer-format.rst`).
pub fn concat_cpio_archives(archives: &[&[u8]]) -> Vec<u8> {
    let total: usize = archives.iter().map(|a| a.len() + 4).sum();
    let mut out = Vec::with_capacity(total);
    for archive in archives {
        out.extend_from_slice(archive);
        pad4(&mut out);
    }
    out
}

pub fn normalize_cpio_path(path: &str) -> Result<String> {
    let trimmed = path.trim_start_matches("./").trim_start_matches('/');
    ensure!(
        !trimmed.is_empty() && !trimmed.contains('\0'),
        "invalid cpio path '{path}'"
    );
    for seg in trimmed.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != "..",
            "unsafe cpio path '{path}'"
        );
    }
    Ok(trimmed.to_string())
}

fn write_cpio_record(out: &mut Vec<u8>, ino: u32, mode: u32, nlink: u32, name: &str, data: &[u8]) {
    let namesize = name.len() + 1;
    let header = format!(
        "070701{ino:08x}{mode:08x}0000000000000000{nlink:08x}00000000{:08x}00000000000000000000000000000000{namesize:08x}00000000",
        data.len()
    );
    debug_assert_eq!(header.len(), 110);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    pad4(out);
    out.extend_from_slice(data);
    pad4(out);
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpio_builder_is_deterministic_aligned_and_concatenable() {
        let mut a = CpioBuilder::default();
        a.add_file("usr/bin/hello", 0o755, b"hi\n".to_vec())
            .unwrap();
        a.add_symlink("bin", "usr/bin").unwrap();

        let mut b = CpioBuilder::default();
        b.add_symlink("bin", "usr/bin").unwrap();
        b.add_file("usr/bin/hello", 0o755, b"hi\n".to_vec())
            .unwrap();

        let bytes_a = a.build();
        let bytes_b = b.build();
        assert_eq!(bytes_a, bytes_b);
        assert!(bytes_a.len().is_multiple_of(4));
        assert!(bytes_a.starts_with(b"070701"));

        let mut overlay = CpioBuilder::default();
        overlay
            .add_file("etc/loam/trust/expect.json", 0o444, b"{}".to_vec())
            .unwrap();
        let merged = concat_cpio_archives(&[&bytes_a, &overlay.build()]);
        assert!(merged.len().is_multiple_of(4));
        assert!(merged.windows(10).filter(|w| *w == b"TRAILER!!!").count() == 2);
    }
}
