//! Offline PE `VS_VERSION_INFO` reader.
//!
//! Reads product name, company name, description, and file version from a
//! file on disk. The file is never loaded or executed.

use core_ipc::PeVersionInfo;

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[derive(Clone, Copy)]
struct Section {
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
}

fn rva_to_offset(sections: &[Section], rva: u32) -> Option<usize> {
    for section in sections {
        let end = section.va.checked_add(section.raw_size.max(1))?;
        if rva >= section.va && rva < end {
            return Some((section.raw_ptr + (rva - section.va)) as usize);
        }
    }
    None
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

/// Reads UTF-16LE text from `start` up to a NUL unit. Returns the text and the
/// offset just after the NUL.
fn read_utf16z(data: &[u8], start: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut pos = start;
    loop {
        let unit = u16_at(data, pos)?;
        pos += 2;
        if unit == 0 {
            break;
        }
        units.push(unit);
        if units.len() > 4096 {
            return None;
        }
    }
    Some((String::from_utf16_lossy(&units), pos))
}

/// Finds the RT_VERSION resource data slice in a PE image.
fn find_version_data(data: &[u8]) -> Option<&[u8]> {
    if data.get(0..2)? != b"MZ" {
        return None;
    }
    let pe_offset = u32_at(data, 0x3C)? as usize;
    if data.get(pe_offset..pe_offset + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe_offset + 4;
    let section_count = u16_at(data, coff + 2)? as usize;
    let optional_size = u16_at(data, coff + 16)? as usize;
    let optional_start = coff + 20;
    let magic = u16_at(data, optional_start)?;
    let data_dir_start = optional_start + if magic == 0x20B { 112 } else { 96 };
    let resource_rva = u32_at(data, data_dir_start + 2 * 8)?;
    let resource_size = u32_at(data, data_dir_start + 2 * 8 + 4)?;
    if resource_rva == 0 || resource_size == 0 {
        return None;
    }

    let sections_start = optional_start + optional_size;
    let mut sections = Vec::with_capacity(section_count.min(96));
    for index in 0..section_count.min(96) {
        let entry = sections_start + index * 40;
        let va = u32_at(data, entry + 12)?;
        let raw_size = u32_at(data, entry + 16)?;
        let raw_ptr = u32_at(data, entry + 20)?;
        sections.push(Section {
            va,
            raw_size,
            raw_ptr,
        });
    }
    let rsrc_base = rva_to_offset(&sections, resource_rva)?;
    if rsrc_base + 16 > data.len() {
        return None;
    }

    // Level 0: resource type directory.
    let type_entry = find_directory_entry(data, rsrc_base, 16)?;
    let type_offset = type_entry & 0x7FFF_FFFF;
    // Level 1: first resource name/id.
    let name_entry = first_directory_entry(data, rsrc_base, type_offset)?;
    // Level 2: first language entry.
    let language_entry = if name_entry & 0x8000_0000 != 0 {
        first_directory_entry(data, rsrc_base, name_entry & 0x7FFF_FFFF)?
    } else {
        name_entry
    };
    let data_entry_offset = rsrc_base + (language_entry & 0x7FFF_FFFF) as usize;
    let data_rva = u32_at(data, data_entry_offset)?;
    let data_size = u32_at(data, data_entry_offset + 4)? as usize;
    let file_offset = rva_to_offset(&sections, data_rva)?;
    let end = file_offset.checked_add(data_size)?;
    data.get(file_offset..end)
}

fn find_directory_entry(data: &[u8], rsrc_base: usize, wanted_id: u32) -> Option<u32> {
    let dir = rsrc_base;
    let named = u16_at(data, dir + 12)? as usize;
    let ids = u16_at(data, dir + 14)? as usize;
    for index in 0..(named + ids).min(4096) {
        let entry = dir + 16 + index * 8;
        let name = u32_at(data, entry)?;
        let offset = u32_at(data, entry + 4)?;
        if name == wanted_id {
            return Some(offset);
        }
    }
    None
}

fn first_directory_entry(data: &[u8], rsrc_base: usize, dir_offset: u32) -> Option<u32> {
    let entry = rsrc_base + dir_offset as usize;
    let named = u16_at(data, entry + 12)? as usize;
    let ids = u16_at(data, entry + 14)? as usize;
    if named + ids == 0 {
        return None;
    }
    u32_at(data, entry + 16 + 4)
}

/// One encoded version block header.
struct Block {
    key: String,
    value_offset: usize,
    value_size: usize,
    children_start: usize,
    end: usize,
}

fn parse_block(data: &[u8], start: usize) -> Option<Block> {
    let length = u16_at(data, start)? as usize;
    let value_length = u16_at(data, start + 2)? as usize;
    let value_type = u16_at(data, start + 4)?;
    if length < 6 || start.checked_add(length)? > data.len() {
        return None;
    }
    let (key, key_end) = read_utf16z(data, start + 6)?;
    let value_offset = align4(key_end);
    // Strings count UTF-16 units; binary values count bytes.
    let value_size = if value_type == 1 {
        value_length.checked_mul(2)?
    } else {
        value_length
    };
    let end = start + length;
    if value_offset.saturating_add(value_size) > end {
        return None;
    }
    let children_start = align4(value_offset + value_size).min(end);
    Some(Block {
        key,
        value_offset,
        value_size,
        children_start,
        end,
    })
}

/// Parses a PE image and returns the fields of its `VS_VERSION_INFO` block.
pub fn parse_version_info(image: &[u8]) -> Option<PeVersionInfo> {
    let data = find_version_data(image)?;
    let top = parse_block(data, 0)?;
    if top.key != "VS_VERSION_INFO" {
        return None;
    }

    let mut fixed_version = String::new();
    if top.value_size >= 52 {
        let signature = u32_at(data, top.value_offset)?;
        if signature == 0xFEEF_04BD {
            let ms = u32_at(data, top.value_offset + 8)?;
            let ls = u32_at(data, top.value_offset + 12)?;
            fixed_version = format!(
                "{}.{}.{}.{}",
                ms >> 16,
                ms & 0xFFFF,
                ls >> 16,
                ls & 0xFFFF
            );
        }
    }

    let mut info = PeVersionInfo {
        file_version: fixed_version,
        ..PeVersionInfo::default()
    };
    let mut cursor = top.children_start;
    let mut guard = 0;
    while cursor + 6 <= top.end && guard < 64 {
        guard += 1;
        let Some(child) = parse_block(data, cursor) else {
            break;
        };
        if child.key == "StringFileInfo" {
            let mut table_cursor = child.children_start;
            let mut table_guard = 0;
            while table_cursor + 6 <= child.end && table_guard < 64 {
                table_guard += 1;
                let Some(table) = parse_block(data, table_cursor) else {
                    break;
                };
                let mut string_cursor = table.children_start;
                let mut string_guard = 0;
                while string_cursor + 6 <= table.end && string_guard < 256 {
                    string_guard += 1;
                    let Some(value) = parse_block(data, string_cursor) else {
                        break;
                    };
                    let units: Vec<u16> = data
                        .get(value.value_offset..value.value_offset + value.value_size)
                        .unwrap_or(&[])
                        .chunks_exact(2)
                        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                        .take_while(|unit| *unit != 0)
                        .collect();
                    let text = String::from_utf16_lossy(&units);
                    match value.key.as_str() {
                        "FileDescription" => info.file_description = text,
                        "CompanyName" => info.company_name = text,
                        "ProductName" => info.product_name = text,
                        "ProductVersion" => info.product_version = text,
                        "LegalCopyright" => info.legal_copyright = text,
                        "OriginalFilename" => info.original_filename = text,
                        "FileVersion" if info.file_version.is_empty() => {
                            info.file_version = text;
                        }
                        _ => {}
                    }
                    string_cursor = align4(value.end);
                }
                table_cursor = align4(table.end);
            }
        }
        cursor = align4(child.end);
    }

    if info.product_name.is_empty()
        && info.company_name.is_empty()
        && info.file_description.is_empty()
        && info.file_version.is_empty()
        && info.product_version.is_empty()
        && info.legal_copyright.is_empty()
        && info.original_filename.is_empty()
    {
        return None;
    }
    Some(info)
}

/// Executable file name from a full path, for knowledge-base lookups.
pub fn file_name_for_insight(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path).trim()
}

/// Reads and parses the version resource of one file on disk.
pub fn read_version_info(path: &str) -> Option<PeVersionInfo> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > 128 * 1024 * 1024 {
        return None;
    }
    let data = std::fs::read(path).ok()?;
    parse_version_info(&data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(out: &mut Vec<u8>, offset: usize, value: u16) {
        out[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(out: &mut Vec<u8>, offset: usize, value: u32) {
        out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn utf16z(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn string_block(key: &str, value: &str) -> Vec<u8> {
        let mut out = vec![0u8; 6];
        out.extend_from_slice(&utf16z(key));
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let val_off = out.len();
        let units: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        for unit in &units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let len = out.len() as u16;
        put_u16(&mut out, 0, len);
        put_u16(&mut out, 2, units.len() as u16);
        put_u16(&mut out, 4, 1);
        let _ = val_off;
        out
    }

    fn container_block(key: &str, children: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; 6];
        out.extend_from_slice(&utf16z(key));
        while out.len() % 4 != 0 {
            out.push(0);
        }
        for child in children {
            for byte in child {
                out.push(*byte);
            }
            while out.len() % 4 != 0 {
                out.push(0);
            }
        }
        let len = out.len() as u16;
        put_u16(&mut out, 0, len);
        put_u16(&mut out, 4, 1);
        out
    }

    fn version_info_bytes() -> Vec<u8> {
        let string_table = container_block(
            "040904b0",
            &[
                string_block("CompanyName", "Demo Corp"),
                string_block("FileDescription", "Demo Tool"),
                string_block("FileVersion", "3.4.5.6"),
                string_block("ProductName", "Demo Product"),
                string_block("ProductVersion", "3.4.0"),
                string_block("LegalCopyright", "(c) Demo Corp"),
                string_block("OriginalFilename", "demo.exe"),
            ],
        );
        let sfi = container_block("StringFileInfo", &[string_table]);
        let mut top = vec![0u8; 6];
        top.extend_from_slice(&utf16z("VS_VERSION_INFO"));
        while top.len() % 4 != 0 {
            top.push(0);
        }
        let fixed_off = top.len();
        let mut fixed = vec![0u8; 52];
        put_u32(&mut fixed, 0, 0xFEEF_04BD);
        put_u32(&mut fixed, 8, (3 << 16) | 4);
        put_u32(&mut fixed, 12, (5 << 16) | 6);
        top.extend_from_slice(&fixed);
        top.extend_from_slice(&sfi);
        while top.len() % 4 != 0 {
            top.push(0);
        }
        let len = top.len() as u16;
        put_u16(&mut top, 0, len);
        put_u16(&mut top, 2, 52);
        put_u16(&mut top, 4, 0);
        let _ = fixed_off;
        top
    }

    fn synthetic_pe() -> Vec<u8> {
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        put_u32(&mut pe, 0x3C, 0x40);
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        put_u16(&mut pe, 0x44, 0x8664);
        put_u16(&mut pe, 0x46, 1);
        put_u16(&mut pe, 0x54, 240);
        put_u16(&mut pe, 0x58, 0x20B);
        let dir = 0x58 + 112;
        put_u32(&mut pe, dir + 16, 0x1000);
        put_u32(&mut pe, dir + 20, 0x1000);
        let section = 0x58 + 240;
        put_u32(&mut pe, section + 12, 0x1000);
        put_u32(&mut pe, section + 16, 0x1000);
        put_u32(&mut pe, section + 20, 0x200);

        // Resource directory tree at raw offset 0x200.
        let rsrc = 0x200usize;
        put_u16(&mut pe, rsrc + 14, 1); // one id entry at type level
        put_u32(&mut pe, rsrc + 16, 16); // RT_VERSION
        put_u32(&mut pe, rsrc + 20, 0x8000_0000 | 0x18);
        put_u16(&mut pe, rsrc + 0x18 + 14, 1);
        put_u32(&mut pe, rsrc + 0x18 + 16, 1);
        put_u32(&mut pe, rsrc + 0x18 + 20, 0x8000_0000 | 0x30);
        put_u16(&mut pe, rsrc + 0x30 + 14, 1);
        put_u32(&mut pe, rsrc + 0x30 + 16, 0x409);
        put_u32(&mut pe, rsrc + 0x30 + 20, 0x48);
        // Data entry at 0x248 points at RVA 0x1060 (raw 0x260).
        let version = version_info_bytes();
        put_u32(&mut pe, rsrc + 0x48, 0x1060);
        put_u32(&mut pe, rsrc + 0x4C, version.len() as u32);
        put_u32(&mut pe, rsrc + 0x50, 0);
        pe[0x260..0x260 + version.len()].copy_from_slice(&version);
        pe
    }

    #[test]
    fn parses_version_info_from_a_synthetic_pe() {
        let pe = synthetic_pe();
        let info = parse_version_info(&pe).expect("parse PE");
        assert_eq!(info.company_name, "Demo Corp");
        assert_eq!(info.file_description, "Demo Tool");
        assert_eq!(info.product_name, "Demo Product");
        assert_eq!(info.file_version, "3.4.5.6");
        assert_eq!(info.product_version, "3.4.0");
        assert_eq!(info.legal_copyright, "(c) Demo Corp");
        assert_eq!(info.original_filename, "demo.exe");
    }

    #[test]
    fn bad_bytes_are_rejected_without_panic() {
        assert!(parse_version_info(&[]).is_none());
        assert!(parse_version_info(b"MZ").is_none());
        assert!(parse_version_info(&[0u8; 256]).is_none());
    }

    #[test]
    fn reads_a_real_windows_binary_when_present() {
        let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))
        else {
            return;
        };
        let path = std::path::PathBuf::from(root)
            .join("System32")
            .join("cmd.exe");
        let path = path.to_string_lossy();
        if std::path::Path::new(path.as_ref()).exists() {
            let info = read_version_info(&path).expect("cmd.exe must have version info");
            assert!(!info.company_name.is_empty());
            assert!(!info.file_description.is_empty());
        }
    }
}
