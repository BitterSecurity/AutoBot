use std::{error::Error, fs, io::Read, path::Path};

const MAX_RULE_BYTES: u64 = 1024 * 1024;
const MAX_RULES: usize = 128;

pub fn read_rules(path: &Path) -> Result<String, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > MAX_RULE_BYTES {
        return Err("rules must be an existing regular file of at most 1 MiB".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err("rules must not be a reparse point".into());
        }
    }
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_RULE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RULE_BYTES {
        return Err("rules exceed 1 MiB".into());
    }
    let document = String::from_utf8(bytes)?;
    let count = document.lines().filter(|line| !line.trim().is_empty()).count();
    if count == 0 || count > MAX_RULES {
        return Err(format!("rules must contain 1..={MAX_RULES} nonempty lines").into());
    }
    Ok(document)
}
