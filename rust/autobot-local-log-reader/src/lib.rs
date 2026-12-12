//! Bounded read-only pages from a caller-authorized, already-open log file.
//!
//! The caller owns opening, source authorization, polling, and cursor storage.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};

const MAX_LINES: usize = 128;
const MAX_LINE_BYTES: usize = 1024 * 1024;
const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub file_instance_id: String,
    pub next_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedLine {
    pub byte_offset: u64,
    pub line: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub lines: Vec<ObservedLine>,
    pub next: Cursor,
    pub incomplete_tail: bool,
    pub has_more: bool,
}

#[derive(Debug)]
pub enum ReadError {
    Io(io::Error),
    InvalidLimit,
    NotRegularFile,
    IdentityUnavailable,
    FileChanged { expected: String, actual: String },
    Truncated { offset: u64, length: u64 },
    InvalidUtf8 { offset: u64 },
    LineTooLong { offset: u64 },
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "local log read: {error}"),
            Self::InvalidLimit => {
                write!(formatter, "local log page limit must be 1 to {MAX_LINES}")
            }
            Self::NotRegularFile => write!(formatter, "local log handle is not a regular file"),
            Self::IdentityUnavailable => {
                write!(formatter, "local log file identity is unavailable")
            }
            Self::FileChanged { .. } => write!(formatter, "local log file identity changed"),
            Self::Truncated { offset, length } => write!(
                formatter,
                "local log was truncated below cursor {offset} to {length} bytes"
            ),
            Self::InvalidUtf8 { offset } => {
                write!(formatter, "local log line at byte {offset} is not UTF-8")
            }
            Self::LineTooLong { offset } => {
                write!(
                    formatter,
                    "local log line at byte {offset} exceeds one mebibyte"
                )
            }
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ReadError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

pub fn begin(file: &File) -> Result<Cursor, ReadError> {
    Ok(Cursor {
        file_instance_id: file_identity(file)?,
        next_offset: 0,
    })
}

/// Read complete lines from a fixed file-size snapshot. The file's seek
/// position belongs to this call; the caller owns the handle between calls.
pub fn read_page(file: &mut File, cursor: &Cursor, limit: usize) -> Result<Page, ReadError> {
    if !(1..=MAX_LINES).contains(&limit) {
        return Err(ReadError::InvalidLimit);
    }
    let actual = file_identity(file)?;
    if actual != cursor.file_instance_id {
        return Err(ReadError::FileChanged {
            expected: cursor.file_instance_id.clone(),
            actual,
        });
    }
    let snapshot_len = file.metadata()?.len();
    if snapshot_len < cursor.next_offset {
        return Err(ReadError::Truncated {
            offset: cursor.next_offset,
            length: snapshot_len,
        });
    }
    file.seek(SeekFrom::Start(cursor.next_offset))?;
    let (lines, next_offset, incomplete_tail) = {
        let snapshot = (&mut *file).take(snapshot_len - cursor.next_offset);
        let mut reader = BufReader::new(snapshot);
        let mut lines = Vec::new();
        let mut next_offset = cursor.next_offset;
        let mut page_bytes = 0;
        let mut incomplete_tail = false;
        while lines.len() < limit {
            let mut bytes = Vec::new();
            let mut bounded = (&mut reader).take((MAX_LINE_BYTES + 2) as u64);
            bounded.read_until(b'\n', &mut bytes)?;
            if bytes.is_empty() {
                break;
            }
            if !bytes.ends_with(b"\n") {
                if bytes.len() > MAX_LINE_BYTES {
                    return Err(ReadError::LineTooLong {
                        offset: next_offset,
                    });
                }
                incomplete_tail = true;
                break;
            }
            let content_len = bytes.len() - 1;
            let content_len = if content_len > 0 && bytes[content_len - 1] == b'\r' {
                content_len - 1
            } else {
                content_len
            };
            if content_len > MAX_LINE_BYTES {
                return Err(ReadError::LineTooLong {
                    offset: next_offset,
                });
            }
            if page_bytes + bytes.len() > MAX_PAGE_BYTES {
                break;
            }
            let line = std::str::from_utf8(&bytes[..content_len])
                .map_err(|_| ReadError::InvalidUtf8 {
                    offset: next_offset,
                })?
                .to_owned();
            lines.push(ObservedLine {
                byte_offset: next_offset,
                line,
            });
            next_offset += bytes.len() as u64;
            page_bytes += bytes.len();
        }
        (lines, next_offset, incomplete_tail)
    };
    let length_after = file.metadata()?.len();
    if length_after < next_offset {
        return Err(ReadError::Truncated {
            offset: next_offset,
            length: length_after,
        });
    }
    Ok(Page {
        lines,
        next: Cursor {
            file_instance_id: cursor.file_instance_id.clone(),
            next_offset,
        },
        incomplete_tail,
        has_more: !incomplete_tail && next_offset < snapshot_len,
    })
}

#[cfg(unix)]
fn file_identity(file: &File) -> Result<String, ReadError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(ReadError::NotRegularFile);
    }
    Ok(format!(
        "unix:{:016x}:{:016x}",
        metadata.dev(),
        metadata.ino()
    ))
}

#[cfg(windows)]
fn file_identity(file: &File) -> Result<String, ReadError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    if !file.metadata()?.is_file() {
        return Err(ReadError::NotRegularFile);
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` owns a live Windows file handle, and `info` is writable for the call.
    let status = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if status == 0 {
        return Err(ReadError::Io(io::Error::last_os_error()));
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    if index == 0 || info.dwVolumeSerialNumber == 0 {
        return Err(ReadError::IdentityUnavailable);
    }
    let created = (u64::from(info.ftCreationTime.dwHighDateTime) << 32)
        | u64::from(info.ftCreationTime.dwLowDateTime);
    Ok(format!(
        "windows:{:08x}:{index:016x}:{created:016x}",
        info.dwVolumeSerialNumber
    ))
}

#[cfg(not(any(unix, windows)))]
fn file_identity(_file: &File) -> Result<String, ReadError> {
    Err(ReadError::IdentityUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use tempfile::tempdir;

    fn create(contents: &[u8]) -> (tempfile::TempDir, std::path::PathBuf, File) {
        let dir = tempdir().unwrap();
        let path = dir.path().join("events.log");
        fs::write(&path, contents).unwrap();
        let file = File::open(&path).unwrap();
        (dir, path, file)
    }

    #[test]
    fn pages_complete_lines_with_stable_offsets() {
        let (_dir, _path, mut file) = create(b"alpha\r\nbeta\n");
        let cursor = begin(&file).unwrap();
        let first = read_page(&mut file, &cursor, 1).unwrap();
        assert_eq!(
            first.lines,
            vec![ObservedLine {
                byte_offset: 0,
                line: "alpha".into()
            }]
        );
        assert_eq!(first.next.next_offset, 7);
        assert!(first.has_more);
        let second = read_page(&mut file, &first.next, 1).unwrap();
        assert_eq!(
            second.lines,
            vec![ObservedLine {
                byte_offset: 7,
                line: "beta".into()
            }]
        );
        assert_eq!(second.next.next_offset, 12);
        assert!(!second.has_more);
        assert_eq!(read_page(&mut file, &cursor, 1).unwrap(), first);
    }

    #[test]
    fn incomplete_line_waits_for_append_without_consuming_cursor() {
        let (_dir, path, mut file) = create(b"complete\npartial");
        let cursor = begin(&file).unwrap();
        let first = read_page(&mut file, &cursor, 8).unwrap();
        assert_eq!(first.lines.len(), 1);
        assert_eq!(first.next.next_offset, 9);
        assert!(first.incomplete_tail);
        let again = read_page(&mut file, &first.next, 8).unwrap();
        assert!(again.lines.is_empty());
        assert!(again.incomplete_tail);
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"-end\n")
            .unwrap();
        let finished = read_page(&mut file, &first.next, 8).unwrap();
        assert_eq!(
            finished.lines,
            vec![ObservedLine {
                byte_offset: 9,
                line: "partial-end".into()
            }]
        );
        assert_eq!(finished.next.next_offset, 21);
    }

    #[test]
    fn truncation_and_replacement_are_discontinuities() {
        let (dir, path, mut file) = create(b"first\nsecond\n");
        let start = begin(&file).unwrap();
        let page = read_page(&mut file, &start, 8).unwrap();
        fs::write(&path, b"x\n").unwrap();
        assert!(matches!(
            read_page(&mut file, &page.next, 8),
            Err(ReadError::Truncated { .. })
        ));
        drop(file);
        fs::rename(&path, dir.path().join("old.log")).unwrap();
        fs::write(&path, b"other\n").unwrap();
        let mut replacement = File::open(&path).unwrap();
        assert!(matches!(
            read_page(&mut replacement, &start, 8),
            Err(ReadError::FileChanged { .. })
        ));
    }

    #[test]
    fn invalid_utf8_and_oversize_fail_without_cursor_advance() {
        let (_dir, _path, mut file) = create(b"\xff\n");
        let cursor = begin(&file).unwrap();
        assert!(matches!(
            read_page(&mut file, &cursor, 8),
            Err(ReadError::InvalidUtf8 { offset: 0 })
        ));
        let long = vec![b'a'; MAX_LINE_BYTES + 1];
        let (_dir, _path, mut file) = create(&[long, vec![b'\n']].concat());
        let cursor = begin(&file).unwrap();
        assert!(matches!(
            read_page(&mut file, &cursor, 8),
            Err(ReadError::LineTooLong { offset: 0 })
        ));
    }

    #[test]
    fn rejects_unbounded_page_request() {
        let (_dir, _path, mut file) = create(b"one\n");
        let cursor = begin(&file).unwrap();
        assert!(matches!(
            read_page(&mut file, &cursor, 0),
            Err(ReadError::InvalidLimit)
        ));
        assert!(matches!(
            read_page(&mut file, &cursor, MAX_LINES + 1),
            Err(ReadError::InvalidLimit)
        ));
    }

    #[test]
    fn page_byte_budget_retains_the_next_line_for_a_later_read() {
        let large_line = vec![b'a'; MAX_LINE_BYTES];
        let mut contents = large_line.clone();
        contents.push(b'\n');
        contents.extend_from_slice(&large_line);
        contents.push(b'\n');
        let (_dir, _path, mut file) = create(&contents);
        let cursor = begin(&file).unwrap();
        let first = read_page(&mut file, &cursor, 8).unwrap();
        assert_eq!(first.lines.len(), 1);
        assert_eq!(first.next.next_offset, (MAX_LINE_BYTES + 1) as u64);
        assert!(first.has_more);
        let second = read_page(&mut file, &first.next, 8).unwrap();
        assert_eq!(second.lines.len(), 1);
        assert!(!second.has_more);
    }
}
