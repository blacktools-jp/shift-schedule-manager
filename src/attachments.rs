use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

pub const MAX_ATTACHMENT_SIZE: usize = 10 * 1024 * 1024;
pub const MAX_UPLOAD_REQUEST_SIZE: usize = MAX_ATTACHMENT_SIZE + 32 * 1024;
const DEFAULT_ATTACHMENT_DIRECTORY: &str = "data/attachments";
const BOUNDARY_MAX_LENGTH: usize = 70;
const PART_HEADER_MAX_LENGTH: usize = 4096;
const TEXT_FIELD_MAX_LENGTH: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentError {
    InvalidInput,
    TooLarge,
    Storage,
}

impl Display for AttachmentError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "attachment input is invalid",
            Self::TooLarge => "attachment exceeds the permitted size",
            Self::Storage => "attachment could not be stored",
        })
    }
}

impl Error for AttachmentError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAttachment {
    pub attachment_id: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub storage_key: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StoreExpenseMultipart {
    pub target_month: String,
    pub label: String,
    pub amount_yen: i64,
    pub note: String,
    pub file_range: Option<Range<usize>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentStore {
    root: PathBuf,
}

impl AttachmentStore {
    pub fn from_env() -> Self {
        let root = std::env::var_os("PALLOG_ATTACHMENT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_ATTACHMENT_DIRECTORY));
        Self::new(root)
    }

    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn store(&self, contents: &[u8]) -> Result<StoredAttachment, AttachmentError> {
        let (content_type, sha256) = validate_attachment(contents)?;
        let size_bytes = i64::try_from(contents.len()).map_err(|_| AttachmentError::TooLarge)?;
        self.write_staged(contents, content_type, sha256, size_bytes, |file, bytes| {
            file.write_all(bytes)
        })
    }

    pub fn remove(&self, storage_key: &str) -> Result<(), AttachmentError> {
        let path = self.path_for_key(storage_key)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(AttachmentError::Storage),
        }
    }

    pub fn read_verified(
        &self,
        storage_key: &str,
        expected_content_type: &str,
        expected_sha256: &str,
    ) -> Result<Vec<u8>, AttachmentError> {
        self.path_for_key(storage_key)?;
        let root = fs::symlink_metadata(&self.root).map_err(|_| AttachmentError::Storage)?;
        if root.file_type().is_symlink() || !root.is_dir() {
            return Err(AttachmentError::Storage);
        }
        let path = self.root.join(storage_key);
        let metadata = fs::symlink_metadata(&path).map_err(|_| AttachmentError::Storage)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_ATTACHMENT_SIZE as u64
        {
            return Err(AttachmentError::Storage);
        }
        let contents = fs::read(path).map_err(|_| AttachmentError::Storage)?;
        let (content_type, sha256) =
            validate_attachment(&contents).map_err(|_| AttachmentError::Storage)?;
        if content_type != expected_content_type || sha256 != expected_sha256 {
            return Err(AttachmentError::Storage);
        }
        Ok(contents)
    }

    fn write_staged<F>(
        &self,
        contents: &[u8],
        content_type: String,
        sha256: String,
        size_bytes: i64,
        write: F,
    ) -> Result<StoredAttachment, AttachmentError>
    where
        F: FnOnce(&mut File, &[u8]) -> io::Result<()>,
    {
        self.ensure_private_root()?;
        let attachment_id = new_attachment_id()?;
        let storage_key = format!("{attachment_id}.blob");
        let final_path = self.path_for_key(&storage_key)?;
        let temporary_path = self.path_for_key(&format!(".{attachment_id}.tmp"))?;
        let mut file = open_private_file(&temporary_path).map_err(|_| AttachmentError::Storage)?;
        let write_result = write(&mut file, contents)
            .and_then(|()| file.sync_all())
            .and_then(|()| fs::hard_link(&temporary_path, &final_path))
            .and_then(|()| fs::remove_file(&temporary_path));
        if write_result.is_err() {
            let _ = fs::remove_file(&temporary_path);
            let _ = fs::remove_file(&final_path);
            return Err(AttachmentError::Storage);
        }
        sync_directory(&self.root).map_err(|_| {
            let _ = fs::remove_file(&final_path);
            AttachmentError::Storage
        })?;
        Ok(StoredAttachment {
            attachment_id,
            content_type,
            size_bytes,
            sha256,
            storage_key,
        })
    }

    fn ensure_private_root(&self) -> Result<(), AttachmentError> {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&self.root)
            .or_else(|error| {
                (error.kind() == io::ErrorKind::AlreadyExists)
                    .then_some(())
                    .ok_or(error)
            })
            .map_err(|_| AttachmentError::Storage)?;
        let metadata = fs::symlink_metadata(&self.root).map_err(|_| AttachmentError::Storage)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(AttachmentError::Storage);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))
                .map_err(|_| AttachmentError::Storage)?;
        }
        Ok(())
    }

    fn path_for_key(&self, storage_key: &str) -> Result<PathBuf, AttachmentError> {
        if storage_key.len() < 16
            || storage_key.len() > 100
            || storage_key.contains("..")
            || !storage_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(AttachmentError::InvalidInput);
        }
        Ok(self.root.join(storage_key))
    }

    #[cfg(test)]
    fn partial_write_for_test<F>(&self, contents: &[u8], write: F) -> Result<(), AttachmentError>
    where
        F: FnOnce(&mut File, &[u8]) -> io::Result<()>,
    {
        self.ensure_private_root()?;
        let attachment_id = new_attachment_id()?;
        let temporary_path = self.path_for_key(&format!(".{attachment_id}.tmp"))?;
        let mut file = open_private_file(&temporary_path).map_err(|_| AttachmentError::Storage)?;
        if write(&mut file, contents).is_err() {
            let _ = fs::remove_file(&temporary_path);
            return Err(AttachmentError::Storage);
        }
        Ok(())
    }
}

pub fn parse_store_expense_multipart(
    content_type: &str,
    body: &[u8],
) -> Result<StoreExpenseMultipart, AttachmentError> {
    if body.len() > MAX_UPLOAD_REQUEST_SIZE {
        return Err(AttachmentError::TooLarge);
    }
    let boundary = multipart_boundary(content_type)?;
    let delimiter = [b"--".as_slice(), boundary.as_bytes()].concat();
    if !body.starts_with(&delimiter) || !body[delimiter.len()..].starts_with(b"\r\n") {
        return Err(AttachmentError::InvalidInput);
    }
    let mut cursor = delimiter.len() + 2;
    let mut fields = BTreeMap::<String, String>::new();
    let mut file_range = None;

    loop {
        let header_end = find_bytes(body, cursor, b"\r\n\r\n")
            .filter(|end| *end - cursor <= PART_HEADER_MAX_LENGTH)
            .ok_or(AttachmentError::InvalidInput)?;
        let headers = parse_part_headers(&body[cursor..header_end])?;
        let data_start = header_end + 4;
        let (data_end, delimiter_start, final_part) =
            next_part_boundary(body, data_start, &delimiter)?;
        let disposition = headers
            .get("content-disposition")
            .ok_or(AttachmentError::InvalidInput)?;
        let (name, has_filename) = parse_content_disposition(disposition)?;
        let value = &body[data_start..data_end];

        if name == "attachment" {
            if !has_filename || file_range.is_some() {
                return Err(AttachmentError::InvalidInput);
            }
            if value.len() > MAX_ATTACHMENT_SIZE {
                return Err(AttachmentError::TooLarge);
            }
            file_range = Some(data_start..data_end);
        } else {
            if has_filename
                || !matches!(
                    name.as_str(),
                    "targetMonth" | "label" | "amountYen" | "note"
                )
                || value.len() > TEXT_FIELD_MAX_LENGTH
            {
                return Err(AttachmentError::InvalidInput);
            }
            let text = std::str::from_utf8(value).map_err(|_| AttachmentError::InvalidInput)?;
            if fields.insert(name, text.to_owned()).is_some() {
                return Err(AttachmentError::InvalidInput);
            }
        }

        if final_part {
            let remaining = &body[delimiter_start..];
            if remaining != b"--" && remaining != b"--\r\n" {
                return Err(AttachmentError::InvalidInput);
            }
            break;
        }
        cursor = delimiter_start + 2;
    }

    let target_month = fields
        .remove("targetMonth")
        .ok_or(AttachmentError::InvalidInput)?;
    let label = fields
        .remove("label")
        .ok_or(AttachmentError::InvalidInput)?;
    let amount_yen = fields
        .remove("amountYen")
        .ok_or(AttachmentError::InvalidInput)?
        .parse::<i64>()
        .map_err(|_| AttachmentError::InvalidInput)?;
    let note = fields.remove("note").unwrap_or_default();
    if !fields.is_empty() {
        return Err(AttachmentError::InvalidInput);
    }
    Ok(StoreExpenseMultipart {
        target_month,
        label,
        amount_yen,
        note,
        file_range,
    })
}

pub fn validate_attachment(contents: &[u8]) -> Result<(String, String), AttachmentError> {
    if contents.is_empty() {
        return Err(AttachmentError::InvalidInput);
    }
    if contents.len() > MAX_ATTACHMENT_SIZE {
        return Err(AttachmentError::TooLarge);
    }
    let content_type = if contents.len() >= 8
        && contents.starts_with(b"%PDF-")
        && contents[5].is_ascii_digit()
        && contents[6] == b'.'
        && contents[7].is_ascii_digit()
    {
        "application/pdf"
    } else if contents.len() >= 4 && contents.starts_with(&[0xff, 0xd8, 0xff]) {
        "image/jpeg"
    } else if contents.len() >= 24
        && contents.starts_with(b"\x89PNG\r\n\x1a\n")
        && &contents[12..16] == b"IHDR"
    {
        "image/png"
    } else {
        return Err(AttachmentError::InvalidInput);
    };
    let digest = Sha256::digest(contents);
    let sha256 = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok((content_type.to_owned(), sha256))
}

fn multipart_boundary(content_type: &str) -> Result<String, AttachmentError> {
    let mut segments = content_type.split(';');
    if !segments.next().is_some_and(|media_type| {
        media_type
            .trim()
            .eq_ignore_ascii_case("multipart/form-data")
    }) {
        return Err(AttachmentError::InvalidInput);
    }
    let boundary = segments.find_map(|segment| {
        let (name, value) = segment.trim().split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("boundary") {
            return None;
        }
        let value = value.trim();
        Some(
            value
                .strip_prefix('"')
                .and_then(|quoted| quoted.strip_suffix('"'))
                .unwrap_or(value)
                .to_owned(),
        )
    });
    let boundary = boundary.ok_or(AttachmentError::InvalidInput)?;
    if boundary.is_empty()
        || boundary.len() > BOUNDARY_MAX_LENGTH
        || !boundary.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'\'' | b'+' | b'_' | b'-' | b'.' | b'/')
        })
    {
        return Err(AttachmentError::InvalidInput);
    }
    Ok(boundary)
}

fn parse_part_headers(headers: &[u8]) -> Result<BTreeMap<String, String>, AttachmentError> {
    let text = std::str::from_utf8(headers).map_err(|_| AttachmentError::InvalidInput)?;
    let mut parsed = BTreeMap::new();
    for line in text.split("\r\n") {
        let (name, value) = line.split_once(':').ok_or(AttachmentError::InvalidInput)?;
        let name = name.trim().to_ascii_lowercase();
        if !matches!(name.as_str(), "content-disposition" | "content-type") {
            return Err(AttachmentError::InvalidInput);
        }
        let value = value.trim().to_owned();
        if parsed.insert(name, value).is_some() {
            return Err(AttachmentError::InvalidInput);
        }
    }
    Ok(parsed)
}

fn parse_content_disposition(value: &str) -> Result<(String, bool), AttachmentError> {
    let parameters = split_header_parameters(value)?;
    if !parameters
        .first()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("form-data"))
    {
        return Err(AttachmentError::InvalidInput);
    }
    let mut name = None;
    let mut has_filename = false;
    for parameter in parameters.iter().skip(1) {
        let (key, raw_value) = parameter
            .trim()
            .split_once('=')
            .ok_or(AttachmentError::InvalidInput)?;
        let key = key.trim();
        let decoded = decode_quoted_parameter(raw_value.trim())?;
        if key.eq_ignore_ascii_case("name") {
            if name.replace(decoded).is_some() {
                return Err(AttachmentError::InvalidInput);
            }
        } else if key.eq_ignore_ascii_case("filename") {
            if has_filename || decoded.is_empty() {
                return Err(AttachmentError::InvalidInput);
            }
            has_filename = true;
        } else {
            return Err(AttachmentError::InvalidInput);
        }
    }
    Ok((name.ok_or(AttachmentError::InvalidInput)?, has_filename))
}

fn split_header_parameters(value: &str) -> Result<Vec<&str>, AttachmentError> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && character == '\\' {
            escaped = true;
        } else if character == '"' {
            quoted = !quoted;
        } else if character == ';' && !quoted {
            parts.push(&value[start..index]);
            start = index + character.len_utf8();
        }
    }
    if quoted || escaped {
        return Err(AttachmentError::InvalidInput);
    }
    parts.push(&value[start..]);
    Ok(parts)
}

fn decode_quoted_parameter(value: &str) -> Result<String, AttachmentError> {
    let quoted = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .ok_or(AttachmentError::InvalidInput)?;
    let mut decoded = String::with_capacity(quoted.len());
    let mut characters = quoted.chars();
    while let Some(character) = characters.next() {
        let character = if character == '\\' {
            characters.next().ok_or(AttachmentError::InvalidInput)?
        } else {
            character
        };
        if character.is_control() {
            return Err(AttachmentError::InvalidInput);
        }
        decoded.push(character);
    }
    Ok(decoded)
}

fn next_part_boundary(
    body: &[u8],
    start: usize,
    delimiter: &[u8],
) -> Result<(usize, usize, bool), AttachmentError> {
    let marker = [b"\r\n".as_slice(), delimiter].concat();
    let mut cursor = start;
    loop {
        let marker_start =
            find_bytes(body, cursor, &marker).ok_or(AttachmentError::InvalidInput)?;
        let suffix_start = marker_start + marker.len();
        let suffix = body
            .get(suffix_start..)
            .ok_or(AttachmentError::InvalidInput)?;
        if suffix.starts_with(b"--") {
            return Ok((marker_start, suffix_start, true));
        }
        if suffix.starts_with(b"\r\n") {
            return Ok((marker_start, suffix_start, false));
        }
        cursor = marker_start + 2;
    }
}

fn find_bytes(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || start > haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| start + offset)
}

fn new_attachment_id() -> Result<String, AttachmentError> {
    let mut bytes = [0u8; 24];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| AttachmentError::Storage)?;
    Ok(format!("AT-{}", URL_SAFE_NO_PAD.encode(bytes)))
}

fn open_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    Ok(file)
}

fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AttachmentError, AttachmentStore, MAX_ATTACHMENT_SIZE, parse_store_expense_multipart,
        validate_attachment,
    };
    use std::fs;
    use std::io::{self, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    fn new_dir() -> PathBuf {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "pallog-attachment-unit-{}-{id}",
            std::process::id()
        ))
    }

    #[test]
    fn accepts_only_the_supported_file_signatures_and_size() {
        let pdf = validate_attachment(b"%PDF-1.7\nreceipt").unwrap();
        assert_eq!(pdf.0, "application/pdf");
        assert_eq!(pdf.1.len(), 64);
        assert_eq!(
            validate_attachment(&[0xff, 0xd8, 0xff, 0x00]).unwrap().0,
            "image/jpeg"
        );
        let mut png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
        png.extend_from_slice(&[0; 8]);
        assert_eq!(validate_attachment(&png).unwrap().0, "image/png");
        assert_eq!(
            validate_attachment(b"MZ executable"),
            Err(AttachmentError::InvalidInput)
        );
        assert_eq!(
            validate_attachment(&vec![b'x'; MAX_ATTACHMENT_SIZE + 1]),
            Err(AttachmentError::TooLarge)
        );
    }

    #[test]
    fn stores_private_opaque_files_with_a_sha256_checksum() {
        let root = new_dir();
        let store = AttachmentStore::new(&root);
        let bytes = b"%PDF-1.7\nreceipt";
        let stored = store.store(bytes).expect("PDF should be stored");
        assert!(stored.storage_key.starts_with("AT-"));
        assert_eq!(stored.content_type, "application/pdf");
        assert_eq!(stored.size_bytes, bytes.len() as i64);
        assert_eq!(stored.sha256.len(), 64);
        assert_eq!(fs::read(root.join(&stored.storage_key)).unwrap(), bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&root).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(root.join(&stored.storage_key))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn removes_partial_upload_files_after_a_write_failure() {
        let root = new_dir();
        let store = AttachmentStore::new(&root);
        let bytes = b"%PDF-1.7\nreceipt";
        let result = store.partial_write_for_test(bytes, |file, bytes| {
            file.write_all(&bytes[..4])?;
            Err(io::Error::other("simulated partial disk write"))
        });
        assert_eq!(result, Err(AttachmentError::Storage));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parses_expense_multipart_fields_and_optional_binary_file() {
        let boundary = "pallog-test-boundary";
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"targetMonth\"\r\n\r\n2026-11\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"label\"\r\n\r\nTrain fare\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"amountYen\"\r\n\r\n850\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"receipt; copy.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.7\nreceipt\r\n--{boundary}--\r\n"
        );
        let parsed = parse_store_expense_multipart(
            &format!("multipart/form-data; boundary={boundary}"),
            body.as_bytes(),
        )
        .expect("well-formed form should parse");
        assert_eq!(parsed.target_month, "2026-11");
        assert_eq!(parsed.label, "Train fare");
        assert_eq!(parsed.amount_yen, 850);
        assert!(parsed.note.is_empty());
        let file_range = parsed
            .file_range
            .expect("file should be represented by a range");
        assert_eq!(&body.as_bytes()[file_range], b"%PDF-1.7\nreceipt");
    }
}
