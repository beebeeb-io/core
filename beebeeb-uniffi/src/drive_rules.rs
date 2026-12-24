//! The Drive rules a phone asks before it shows or writes anything: names,
//! service folders, what a preview shows, how thumbnails are made.

use beebeeb_core::{
    name_clash::{ItemKind, TakenNames, numbered_name},
    name_tag::normalize_for_tag,
    path_safety::{Rules, check_component},
    system_folders::{MaintenanceOperation, client_maintenance_may_touch},
};

/// Which viewer and icon a file gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PreviewKind {
    Image,
    Raw,
    Svg,
    Video,
    Audio,
    Pdf,
    Word,
    Excel,
    Powerpoint,
    Markdown,
    Code,
    Text,
    Html,
    Zip,
    Archive,
    Other,
}

/// The extensions a preview shows as text, with the type a new file of that
/// extension is stored under.
const TEXT_TYPES: &[(&str, &str)] = &[
    ("txt", "text/plain"),
    ("md", "text/markdown"),
    ("markdown", "text/markdown"),
    ("csv", "text/csv"),
    ("json", "application/json"),
    ("xml", "application/xml"),
    ("html", "text/html"),
    ("htm", "text/html"),
    ("css", "text/css"),
    ("js", "application/javascript"),
    ("log", "text/plain"),
    ("rtf", "application/rtf"),
    ("vue", "text/plain"),
    ("svelte", "text/plain"),
    ("astro", "text/plain"),
    ("kt", "text/x-kotlin"),
    ("swift", "text/x-swift"),
    ("cs", "text/x-csharp"),
    ("dart", "text/x-dart"),
    ("r", "text/x-r"),
    ("ex", "text/x-elixir"),
    ("exs", "text/x-elixir"),
    ("zig", "text/x-zig"),
    ("nim", "text/x-nim"),
    ("v", "text/x-v"),
    ("proto", "text/x-protobuf"),
    ("cmake", "text/x-cmake"),
    ("py", "text/x-python"),
    ("jsx", "text/jsx"),
    ("ts", "text/x-typescript"),
    ("tsx", "text/x-typescript"),
    ("rs", "text/x-rust"),
    ("go", "text/x-go"),
    ("rb", "text/x-ruby"),
    ("java", "text/x-java"),
    ("c", "text/x-c"),
    ("cpp", "text/x-c++"),
    ("h", "text/x-c"),
    ("hpp", "text/x-c++"),
    ("php", "text/x-php"),
    ("sh", "application/x-sh"),
    ("bash", "application/x-sh"),
    ("zsh", "application/x-sh"),
    ("scss", "text/css"),
    ("less", "text/css"),
    ("yaml", "text/yaml"),
    ("yml", "text/yaml"),
    ("toml", "text/x-toml"),
    ("ini", "text/x-ini"),
    ("conf", "text/plain"),
    ("sql", "application/sql"),
    ("graphql", "application/graphql"),
    ("dockerfile", "text/x-dockerfile"),
    ("makefile", "text/x-makefile"),
    ("mjs", "application/javascript"),
    ("cjs", "application/javascript"),
    ("pyw", "text/x-python"),
    ("cc", "text/x-c++"),
    ("cxx", "text/x-c++"),
    ("hxx", "text/x-c++"),
    ("cfg", "text/x-ini"),
    ("tsv", "text/tab-separated-values"),
    ("gitignore", "text/plain"),
    ("gitattributes", "text/plain"),
    ("env", "text/plain"),
];

/// By name and stored type. The text after the last dot is the extension; a
/// name without a dot (`Dockerfile`) is its own.
#[uniffi::export]
pub fn preview_kind(name: String, mime: Option<String>) -> PreviewKind {
    kind_of(&name, mime.as_deref())
}

pub(crate) fn kind_of(name: &str, mime: Option<&str>) -> PreviewKind {
    use PreviewKind::*;
    let name = name.to_lowercase();
    let ext = name.rsplit('.').next().unwrap_or_default();
    let mime = mime.unwrap_or_default().trim().to_lowercase();
    let mime = mime.as_str();
    let is = |exts: &[&str]| exts.contains(&ext);

    if mime == "image/svg+xml" || ext == "svg" {
        Svg
    } else if is(&["cr2", "cr3", "arw", "nef", "raf", "dng"]) {
        Raw
    } else if mime.starts_with("image/") || is(&["jpg", "jpeg", "png", "gif", "webp", "heic", "heif"]) {
        Image
    } else if mime == "application/pdf" || ext == "pdf" {
        Pdf
    } else if mime.starts_with("audio/") || is(&["mp3", "m4a", "aac", "wav", "flac", "ogg"]) {
        Audio
    } else if mime.starts_with("video/") || is(&["mp4", "mov", "m4v", "webm"]) {
        Video
    } else if mime == "text/html" || is(&["html", "htm"]) {
        Html
    } else if matches!(
        mime,
        "application/zip" | "application/x-zip-compressed" | "application/x-zip"
    ) || ext == "zip"
    {
        Zip
    } else if matches!(mime, "application/x-tar" | "application/gzip" | "application/x-gzip")
        || is(&["tar", "gz", "tgz"])
    {
        Archive
    } else if mime.contains("presentationml") || mime == "application/vnd.ms-powerpoint" || is(&["pptx", "ppt"]) {
        Powerpoint
    } else if mime.contains("wordprocessingml") || mime == "application/msword" || is(&["docx", "doc"]) {
        Word
    } else if mime.contains("spreadsheet") && !mime.contains("opendocument")
        || matches!(mime, "application/vnd.ms-excel" | "text/csv" | "application/csv")
        || is(&["xlsx", "xls", "csv", "tsv"])
    {
        Excel
    } else if mime.starts_with("text/")
        || matches!(mime, "application/json" | "application/xml")
        || TEXT_TYPES.iter().any(|(known, _)| *known == ext)
    {
        if mime == "text/markdown" || is(&["md", "markdown"]) {
            Markdown
        } else if is(&["txt", "log", "rtf", "env", "gitignore", "gitattributes"])
            || !TEXT_TYPES.iter().any(|(known, _)| *known == ext)
        {
            Text
        } else {
            Code
        }
    } else {
        Other
    }
}

/// How much of a text file a preview reads and shows.
#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct PreviewLimits {
    pub text_bytes: u64,
    pub text_chars: u64,
}

#[uniffi::export]
pub fn preview_limits() -> PreviewLimits {
    PreviewLimits {
        text_bytes: 5 * 1024 * 1024,
        text_chars: 300_000,
    }
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum ThumbnailSizeKind {
    Small,
    Medium,
    Large,
}

#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct ThumbnailStepData {
    pub max_dimension: u32,
    /// 0 to 1.
    pub quality: f32,
}

/// Try the steps in order and take the first result of at most `max_bytes`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ThumbnailPolicyData {
    pub steps: Vec<ThumbnailStepData>,
    pub max_bytes: u64,
    pub format: String,
}

/// What the phone makes: small and medium keep one quality and get narrower,
/// large keeps its width and gives up quality.
#[uniffi::export]
pub fn thumbnail_policy(size: ThumbnailSizeKind) -> ThumbnailPolicyData {
    let (steps, max_kib): (&[(u32, f32)], u64) = match size {
        ThumbnailSizeKind::Small => (&[(384, 0.35), (320, 0.35), (256, 0.35)], 24),
        ThumbnailSizeKind::Medium => (&[(768, 0.35), (640, 0.35), (512, 0.35)], 100),
        ThumbnailSizeKind::Large => (
            &[
                (1600, 0.90),
                (1600, 0.82),
                (1600, 0.74),
                (1600, 0.66),
                (1600, 0.58),
                (1600, 0.50),
            ],
            480,
        ),
    };
    ThumbnailPolicyData {
        steps: steps
            .iter()
            .map(|&(max_dimension, quality)| ThumbnailStepData { max_dimension, quality })
            .collect(),
        max_bytes: max_kib * 1024,
        format: "webp".into(),
    }
}

/// Whether the app may change a folder: not one a service manages.
#[uniffi::export]
pub fn may_touch_folder(managed_by: Option<String>) -> bool {
    client_maintenance_may_touch(managed_by.as_deref(), None, MaintenanceOperation::Repair)
}

/// "Keep both": the name with ` (2)`, ` (3)`, ... that no sibling in `taken` has.
#[uniffi::export]
pub fn keep_both_name(name: String, is_folder: bool, taken: Vec<String>) -> String {
    let kind = if is_folder { ItemKind::Folder } else { ItemKind::File };
    numbered_name(&name, kind, &taken.iter().map(String::as_str).collect::<TakenNames>())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NewItemKind {
    /// Also a rename: any name a file or folder may have.
    Named,
    /// A new note: the name takes `.md`.
    Markdown,
    /// A new text file: the name takes the extension typed beside it.
    Text,
}

/// `problem` is ready to show; without one, `name` may be written.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NewNameCheck {
    pub name: String,
    pub mime_type: Option<String>,
    pub opens_in_editor: bool,
    /// Says where `.csv`, `.html` and `.svg` open instead of the editor.
    pub note: Option<String>,
    pub problem: Option<String>,
    pub problem_in_extension: bool,
}

/// `extension` counts for [`NewItemKind::Text`] only. `taken` holds the
/// sibling names the new name may not repeat.
#[uniffi::export]
pub fn check_new_name(name: String, extension: Option<String>, kind: NewItemKind, taken: Vec<String>) -> NewNameCheck {
    let mut check = NewNameCheck {
        name: String::new(),
        mime_type: None,
        opens_in_editor: false,
        note: None,
        problem: None,
        problem_in_extension: false,
    };
    let mut base = name.trim();
    let full = match kind {
        NewItemKind::Named => base.to_owned(),
        NewItemKind::Markdown => {
            if base.to_lowercase().ends_with(".md") {
                base = base[..base.len() - 3].trim();
            }
            check.mime_type = Some("text/markdown".into());
            check.opens_in_editor = true;
            format!("{base}.md")
        }
        NewItemKind::Text => {
            let ext = extension
                .unwrap_or_default()
                .trim()
                .trim_start_matches('.')
                .to_lowercase();
            match text_extension(&ext) {
                Ok(note) => {
                    check.opens_in_editor = note.is_none();
                    check.note = note;
                }
                Err(problem) => {
                    check.problem = Some(problem);
                    check.problem_in_extension = true;
                    return check;
                }
            }
            let mime = TEXT_TYPES
                .iter()
                .find(|(known, _)| *known == ext)
                .map_or("text/plain", |(_, mime)| *mime);
            check.mime_type = Some(mime.into());
            format!("{base}.{ext}")
        }
    };
    check.problem = if base.is_empty() {
        Some("Give it a name.".into())
    } else if full.contains(['/', '\\']) {
        Some("A name cannot contain / or \\.".into())
    } else if full.chars().any(char::is_control) {
        Some("A name cannot contain line breaks or other control characters.".into())
    } else if full.len() > 255 {
        Some(format!(
            "That name is too long: {} bytes, and the limit is 255 (letters with accents and emoji count as more than one).",
            full.len()
        ))
    } else if check_component(&full, Rules::Portable).is_err() || normalize_for_tag(&full).is_err() {
        Some("That name cannot be used.".into())
    } else if taken.iter().map(String::as_str).collect::<TakenNames>().contains(&full) {
        Some(format!("“{full}” already exists in this folder."))
    } else {
        None
    };
    check.name = full;
    check
}

/// Whether a plain-text file may take `ext`: `Ok` with a note when it opens
/// somewhere else than the editor.
fn text_extension(ext: &str) -> Result<Option<String>, String> {
    if ext.is_empty() {
        return Err("Add an extension, like .txt.".into());
    }
    if ext.len() > 16 || !ext.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("An extension is letters and numbers only, like .py.".into());
    }
    let office = || format!(".{ext} is an Office format, not plain text. Office files are coming soon.");
    let binary = || format!(".{ext} is a binary format, not plain text.");
    // `.key` is allowed: it is also a plain-text PEM key.
    match ext {
        "pages" | "numbers" => {
            return Err(format!(
                ".{ext} is an Apple iWork format, not plain text. It is not supported yet."
            ));
        }
        "odt" | "ods" | "odp" | "odg" | "odf" | "odb" | "odc" | "odm" | "ott" | "ots" | "otp" | "otg" => {
            return Err(format!(".{ext} is a LibreOffice format, not plain text."));
        }
        "docm" | "dotx" | "dotm" | "dot" | "xlsm" | "xlsb" | "xltx" | "xltm" | "xlt" | "xlam" | "xla" | "pptm"
        | "potx" | "potm" | "pot" | "ppsx" | "ppsm" | "pps" | "ppam" | "ppa" | "pub" | "accdb" | "mdb" | "one"
        | "vsdx" | "vsd" | "vsdm" | "vstx" | "vstm" | "vss" | "vst" | "mpp" => return Err(office()),
        "jxl" | "jp2" | "avif" | "bmp" | "tif" | "tiff" | "ico" | "icns" | "raw" | "orf" | "rw2" | "psd" | "ai"
        | "sketch" | "xcf" | "avi" | "mkv" | "mpg" | "mpeg" | "wmv" | "flv" | "3gp" | "opus" | "wma" | "aif"
        | "aiff" | "caf" | "mid" | "midi" | "ttf" | "otf" | "ttc" | "woff" | "woff2" | "eot" | "rar" | "7z" | "bz2"
        | "xz" | "zst" | "lz4" | "cab" | "dmg" | "iso" | "img" | "deb" | "rpm" | "msi" | "pkg" | "exe" | "dll"
        | "app" | "apk" | "aab" | "ipa" | "bin" | "so" | "dylib" | "o" | "a" | "lib" | "jar" | "war" | "class"
        | "wasm" | "pyc" | "epub" | "mobi" | "sqlite" | "sqlite3" | "db" => return Err(binary()),
        _ => {}
    }
    match kind_of(&format!("x.{ext}"), None) {
        PreviewKind::Html => Ok(Some(format!(
            ".{ext} opens in the web view, not the editor, on this device."
        ))),
        PreviewKind::Svg => Ok(Some(format!(
            ".{ext} opens in the image view, not the editor, on this device."
        ))),
        PreviewKind::Excel if ext == "csv" || ext == "tsv" => Ok(Some(format!(
            ".{ext} opens in the table view, not the editor, on this device."
        ))),
        PreviewKind::Word | PreviewKind::Excel | PreviewKind::Powerpoint => Err(office()),
        PreviewKind::Pdf => Err(".pdf is not plain text, so a text file cannot be one.".into()),
        PreviewKind::Image
        | PreviewKind::Raw
        | PreviewKind::Video
        | PreviewKind::Audio
        | PreviewKind::Zip
        | PreviewKind::Archive => Err(binary()),
        PreviewKind::Markdown | PreviewKind::Code | PreviewKind::Text | PreviewKind::Other => Ok(None),
    }
}
