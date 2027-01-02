//! Codes against the values printed in the RFCs, one export file of every app we import from, and what goes into the
//! vault and a backup file comes out again.
//!
//! The files in `exports/` were made by a separate script, not by this crate. They hold the key of RFC 6238; the
//! password of the locked ones is "correct horse".

use std::fs;
use std::path::PathBuf;

use beebeeb_otp::code::{code_at, hotp};
use beebeeb_otp::vault::OtpVault;
use beebeeb_otp::{
    OtpAlgorithm, OtpDetails, OtpError, OtpImport, OtpKind, OtpNewCode, OtpOptions, OtpSkipReason, OtpSource, OtpTile,
    new_device_id, new_vault_key, read_file,
};

/// "12345678901234567890", the key of both RFCs.
const KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const PASSWORD: &str = "correct horse";
/// The time of the first line in the table of RFC 6238.
const AT_59_SECONDS: i64 = 59_000;

/// A folder of its own for every test, gone when the test ends.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("beebeeb-otp-{}", new_device_id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn vault(&self) -> String {
        self.0.join("codes.vault").to_str().unwrap().to_owned()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn details(service: &str) -> OtpDetails {
    OtpDetails {
        service: service.to_owned(),
        account: "anna@example.com".to_owned(),
        ..OtpDetails::default()
    }
}

fn all(import: &OtpImport, vault: &OtpVault) -> Vec<u32> {
    import.rows(vault).iter().map(|row| row.index).collect()
}

#[test]
fn counter_codes_are_those_of_rfc_4226() {
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489",
    ];
    for (counter, expected) in (0u64..).zip(expected) {
        let code = hotp(b"12345678901234567890", OtpAlgorithm::Sha1, 6, counter).unwrap();
        assert_eq!(code, expected, "counter {counter}");
    }
}

#[test]
fn time_codes_are_those_of_rfc_6238() {
    let secret = |bytes: usize| -> Vec<u8> { b"1234567890".iter().copied().cycle().take(bytes).collect() };
    let table = [
        (59, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];
    for (seconds, sha1, sha256, sha512) in table {
        for (algorithm, bytes, expected) in [
            (OtpAlgorithm::Sha1, 20, sha1),
            (OtpAlgorithm::Sha256, 32, sha256),
            (OtpAlgorithm::Sha512, 64, sha512),
        ] {
            let options = OtpOptions {
                kind: OtpKind::Totp { period_secs: 30 },
                algorithm,
                digits: 8,
            };
            let code = code_at("", &secret(bytes), &options, seconds * 1000).unwrap();
            assert_eq!(code.code, expected, "{algorithm:?} at {seconds}");
        }
    }
}

/// One export file of an app in `exports/`: its name, the source it is read as, its bytes and the password when it is
/// locked. The locked ones were made outside this crate:
/// - `proton-locked.json`: key from `/bin/argon2 protonsaltletter -id -v 13 -t 2 -k 19456 -p 1 -l 32 -r`, sealed with
///   `node` `crypto.createCipheriv('aes-256-gcm', …)`, a random 12-byte nonce and the associated data
///   `proton.authenticator.export.v1`; salt and nonce + sealed + tag in base64.
/// - `stratum-locked.stratum`: `/bin/argon2 stratumlockedabc -id -v 13 -t 3 -k 65536 -p 4 -l 32 -r`, AES-256-GCM with
///   no associated data, under the header `AUTHENTICATORPRO` with the salt and the nonce in front.
/// - `andotp-locked.json.aes`: `crypto.pbkdf2Sync` with SHA-1, 150,000 rounds, 32 bytes, AES-256-GCM with no
///   associated data; 4 bytes of rounds, salt and nonce in front.
/// - `bitwarden-locked.json`: `node` `crypto.argon2Sync('argon2id', …)` with 32 MiB, 6 passes, 4 lanes and the SHA-256
///   of the text of the salt, both keys by hand with `crypto.createHmac` (one block of HKDF-Expand), then
///   `aes-256-cbc` and HMAC-SHA256 over the IV and the sealed bytes.
/// - `stratum-old-locked.stratum`: `crypto.pbkdf2Sync` with SHA-1, 64,000 rounds, 32 bytes, `aes-256-cbc`; the header
///   `AuthenticatorPro`, the salt and the IV in front.
const SAMPLES: [(&str, OtpSource, &[u8], Option<&str>); 24] = [
    (
        "google",
        OtpSource::GoogleAuthenticator,
        include_bytes!("exports/google.txt"),
        None,
    ),
    ("aegis", OtpSource::Aegis, include_bytes!("exports/aegis.json"), None),
    (
        "aegis, locked",
        OtpSource::Aegis,
        include_bytes!("exports/aegis-locked.json"),
        Some(PASSWORD),
    ),
    ("2fas", OtpSource::TwoFas, include_bytes!("exports/2fas.2fas"), None),
    (
        "2fas, locked",
        OtpSource::TwoFas,
        include_bytes!("exports/2fas-locked.2fas"),
        Some(PASSWORD),
    ),
    ("ente", OtpSource::EnteAuth, include_bytes!("exports/ente.txt"), None),
    (
        "raivo",
        OtpSource::Raivo,
        include_bytes!("exports/raivo-otp-export.json"),
        None,
    ),
    (
        "links",
        OtpSource::PlainLinks,
        include_bytes!("exports/links.txt"),
        None,
    ),
    (
        "proton",
        OtpSource::ProtonAuthenticator,
        include_bytes!("exports/proton.json"),
        None,
    ),
    (
        "proton, locked",
        OtpSource::ProtonAuthenticator,
        include_bytes!("exports/proton-locked.json"),
        Some(PASSWORD),
    ),
    (
        "bitwarden",
        OtpSource::Bitwarden,
        include_bytes!("exports/bitwarden.json"),
        None,
    ),
    (
        "bitwarden, csv",
        OtpSource::Bitwarden,
        include_bytes!("exports/bitwarden.csv"),
        None,
    ),
    (
        "bitwarden, locked",
        OtpSource::Bitwarden,
        include_bytes!("exports/bitwarden-locked.json"),
        Some(PASSWORD),
    ),
    (
        "stratum",
        OtpSource::Stratum,
        include_bytes!("exports/stratum.json"),
        None,
    ),
    (
        "stratum, locked",
        OtpSource::Stratum,
        include_bytes!("exports/stratum-locked.stratum"),
        Some(PASSWORD),
    ),
    (
        "stratum, the older locked file",
        OtpSource::Stratum,
        include_bytes!("exports/stratum-old-locked.stratum"),
        Some(PASSWORD),
    ),
    ("andotp", OtpSource::AndOtp, include_bytes!("exports/andotp.json"), None),
    (
        "andotp, locked",
        OtpSource::AndOtp,
        include_bytes!("exports/andotp-locked.json.aes"),
        Some(PASSWORD),
    ),
    (
        "freeotp",
        OtpSource::FreeOtp,
        include_bytes!("exports/freeotp.json"),
        None,
    ),
    (
        "apple passwords",
        OtpSource::ApplePasswords,
        include_bytes!("exports/apple-passwords.csv"),
        None,
    ),
    (
        "1password",
        OtpSource::OnePassword,
        include_bytes!("exports/1password.csv"),
        None,
    ),
    (
        "keepassxc",
        OtpSource::KeePassXc,
        include_bytes!("exports/keepassxc.csv"),
        None,
    ),
    (
        "lastpass",
        OtpSource::LastPass,
        include_bytes!("exports/lastpass.csv"),
        None,
    ),
    (
        "lastpass authenticator",
        OtpSource::LastPass,
        include_bytes!("exports/lastpass-authenticator.json"),
        None,
    ),
];

#[test]
fn every_export_gives_its_code() {
    for (name, source, bytes, password) in SAMPLES {
        if password.is_some() {
            assert!(
                matches!(read_file(name, bytes, None), Err(OtpError::NeedsPassword)),
                "{name}"
            );
            assert!(
                matches!(read_file(name, bytes, Some("wrong")), Err(OtpError::WrongPassword)),
                "{name}"
            );
        }
        let import = read_file(name, bytes, password).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(import.source(), source, "{name}");
        assert!(import.skipped().is_empty(), "{name}");

        let folder = Folder::new();
        let vault = OtpVault::open(&folder.vault(), &new_vault_key(), &new_device_id()).unwrap();
        let report = vault.import(&import, &all(&import, &vault), true).unwrap();
        assert_eq!(report.added, 1, "{name}");
        let items = vault.snapshot().items;
        assert_eq!(items.len(), 1, "{name}");
        assert_eq!(
            (items[0].service.as_str(), items[0].account.as_str()),
            ("GitHub", "anna@example.com"),
            "{name}"
        );
        assert_eq!(vault.codes_at(AT_59_SECONDS)[0].code, "287082", "{name}");

        let again = vault.import(&import, &all(&import, &vault), true).unwrap();
        assert_eq!((again.added, again.already_here), (0, 1), "{name}: a second time");
    }
}

/// Bitwarden Authenticator on Android writes its names without quotes around them.
#[test]
fn a_name_with_a_comma_or_a_quote_stays_whole() {
    let import = read_file("", include_bytes!("exports/bitwarden-authenticator.csv"), None).unwrap();
    assert_eq!(import.source(), OtpSource::Bitwarden);
    assert!(import.skipped().is_empty());

    let folder = Folder::new();
    let vault = OtpVault::open(&folder.vault(), &new_vault_key(), &new_device_id()).unwrap();
    assert_eq!(vault.import(&import, &all(&import, &vault), true).unwrap().added, 2);
    let codes = vault.codes_at(AT_59_SECONDS);
    for (service, expected) in [("Smith, Jones & Co", "287082"), ("The \"Blue\" Shop", "46119246")] {
        let items = vault.snapshot().items;
        let item = items.iter().find(|item| item.service == service).expect(service);
        assert_eq!(item.account, "anna@example.com", "{service}");
        let code = codes.iter().find(|code| code.id == item.id).expect(service);
        assert_eq!(code.code, expected, "{service}");
    }
}

/// A row without a certain link is skipped under its own name; the rows around it are read.
#[test]
fn a_bad_row_of_bitwarden_authenticator_is_skipped_alone() {
    let link = |name: &str| format!("otpauth://totp/{name}?secret={KEY}&issuer={name}");
    let file = [
        "folder,favorite,type,name,login_uri,login_totp".to_owned(),
        format!(",,1,First,,{},First,30,6", link("First")),
        format!(",,1,Two, links,,{},{},Two, links,30,6", link("A"), link("B")),
        ",,1,\"Cut, off,,otpauth://totp/Cut".to_owned(),
        // The names in the row differ, so the one in the link counts.
        format!(",,1,Not, sure,,{},Not,30,6", link("Sure")),
        format!(",,1,\",,{},\",30,6", link("%22")),
        // Cut off inside its key: half a key makes wrong codes.
        ",,1,Half,,otpauth://totp/Half?secret=GEZDGNBV".to_owned(),
    ]
    .join("\n");
    let import = read_file("", file.as_bytes(), None).unwrap();
    let skipped: Vec<_> = import.skipped().into_iter().map(|row| (row.name, row.reason)).collect();
    assert_eq!(
        skipped,
        [
            ("Two, links".to_owned(), OtpSkipReason::BadKey),
            ("\"Cut, off".to_owned(), OtpSkipReason::BadKey),
            ("Half".to_owned(), OtpSkipReason::BadKey)
        ]
    );
    let folder = Folder::new();
    let vault = OtpVault::open(&folder.vault(), &new_vault_key(), &new_device_id()).unwrap();
    let services: Vec<String> = import.rows(&vault).into_iter().map(|row| row.service).collect();
    assert_eq!(services, ["First", "Sure", "\""]);
}

/// On the iPhone Bitwarden Authenticator writes the columns of a vault, also without quotes. A row of a vault keeps its
/// quotes and may run on in the next line.
#[test]
fn a_name_with_a_comma_or_a_quote_stays_whole_on_the_iphone() {
    let link = format!("otpauth://totp/a?secret={KEY}");
    let file = [
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp".to_owned(),
        format!(",1,login,Smith, Jones & Co,,,0,,anna@example.com,,{link}"),
        String::new(),
        format!(",,login,\"Blue\" Shop,,,0,,Anna, home,,{KEY}"),
        String::new(),
        format!(",,login,\",,,0,,,,{link}"),
        String::new(),
        format!(",,login,Two, links {link},,,0,,,,{link}"),
        String::new(),
        format!(",,login,Comma,,,0,,carl,,{link}&issuer=Foo,, Inc"),
        String::new(),
        format!(",,login,\"Vault, item\",\"a note\nof two lines\",,0,https://example.com,bob,\"not,read\",{KEY}"),
        // A key of a vault may have a line break in it.
        format!(",,login,Broken key,,,0,,dora,,\"{}\n{}\"", &KEY[..8], &KEY[8..]),
    ]
    .join("\n");
    let import = read_file("", file.as_bytes(), None).unwrap();
    assert_eq!(import.source(), OtpSource::Bitwarden);
    let skipped: Vec<_> = import.skipped().into_iter().map(|row| (row.name, row.reason)).collect();
    assert_eq!(skipped, [("Code without a name".to_owned(), OtpSkipReason::BadKey)]);
    let folder = Folder::new();
    let vault = OtpVault::open(&folder.vault(), &new_vault_key(), &new_device_id()).unwrap();
    let names: Vec<_> = import
        .rows(&vault)
        .into_iter()
        .map(|row| (row.service, row.account))
        .collect();
    let expected = [
        ("Smith, Jones & Co", "anna@example.com"),
        ("\"Blue\" Shop", "Anna, home"),
        ("\"", "a"),
        ("Comma", "carl"),
        ("Vault, item", "bob"),
        ("Broken key", "dora"),
    ];
    assert_eq!(
        names,
        expected.map(|(service, account)| (service.to_owned(), account.to_owned()))
    );
}

/// The end of a vault that is cut off inside a password: no part of it becomes a name or a key.
#[test]
fn a_password_that_is_cut_off_is_never_read() {
    let file = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
        ,,login,GitHub,,,0,,bob,\"pa,,GEZDGNBV";
    assert!(matches!(read_file("", file.as_bytes(), None), Err(OtpError::Damaged)));
}

/// The name, the account and the folder of every code, and the names that were left out.
fn overview(import: &OtpImport) -> (Vec<[String; 3]>, Vec<(String, OtpSkipReason)>) {
    let folder = Folder::new();
    let vault = OtpVault::open(&folder.vault(), &new_vault_key(), &new_device_id()).unwrap();
    let rows = import.rows(&vault).into_iter();
    (
        rows.map(|row| [row.service, row.account, row.group.unwrap_or_default()])
            .collect(),
        import.skipped().into_iter().map(|row| (row.name, row.reason)).collect(),
    )
}

/// The samples have a second row with a link where the password stands, and no code.
#[test]
fn a_password_manager_gives_its_folder_and_favourite_and_no_password() {
    for (source, bytes, group, favorite) in [
        (
            OtpSource::ApplePasswords,
            &include_bytes!("exports/apple-passwords.csv")[..],
            "",
            false,
        ),
        (
            OtpSource::OnePassword,
            &include_bytes!("exports/1password.csv")[..],
            "",
            true,
        ),
        (
            OtpSource::KeePassXc,
            &include_bytes!("exports/keepassxc.csv")[..],
            "Code",
            false,
        ),
        (
            OtpSource::LastPass,
            &include_bytes!("exports/lastpass.csv")[..],
            "Work",
            true,
        ),
    ] {
        let import = read_file("", bytes, None).unwrap();
        assert_eq!(import.source(), source);
        let (rows, skipped) = overview(&import);
        assert_eq!(
            rows,
            [["GitHub", "anna@example.com", group].map(str::to_owned)],
            "{source:?}"
        );
        assert!(skipped.is_empty(), "{source:?}");

        let folder = Folder::new();
        let vault = OtpVault::open(&folder.vault(), &new_vault_key(), &new_device_id()).unwrap();
        vault.import(&import, &all(&import, &vault), true).unwrap();
        let item = &vault.snapshot().items[0];
        assert_eq!(item.favorite, favorite, "{source:?}");
        assert_eq!(item.note, "", "{source:?}");
    }
}

#[test]
fn the_authenticator_of_lastpass_gives_its_folder_favourite_digits_and_period() {
    let sample = include_str!("exports/lastpass-authenticator.json");
    let changed = sample
        .replace("\"digits\": 6", "\"digits\": 8")
        .replace("\"timeStep\": 30", "\"timeStep\": 60");
    for (file, digits, period_secs) in [(sample, 6, 30), (changed.as_str(), 8, 60)] {
        let import = read_file("", file.as_bytes(), None).unwrap();
        let (rows, skipped) = overview(&import);
        assert_eq!(rows, [["GitHub", "anna@example.com", "Work"].map(str::to_owned)]);
        assert!(skipped.is_empty());

        let folder = Folder::new();
        let vault = OtpVault::open(&folder.vault(), &new_vault_key(), &new_device_id()).unwrap();
        vault.import(&import, &all(&import, &vault), true).unwrap();
        let item = &vault.snapshot().items[0];
        assert!(item.favorite);
        assert_eq!(item.options.digits, digits);
        assert_eq!(item.options.kind, OtpKind::Totp { period_secs });
    }

    // The names from the QR code count when the others are empty, and an unknown algorithm is left out.
    let renamed = sample
        .replace("\"issuerName\": \"GitHub\"", "\"issuerName\": \"\"")
        .replace("\"userName\": \"anna@example.com\"", "\"userName\": \"\"");
    let (rows, _) = overview(&read_file("", renamed.as_bytes(), None).unwrap());
    assert_eq!(rows, [["github.com", "anna", "Work"].map(str::to_owned)]);
    let unknown = sample.replace("\"SHA1\"", "\"MD5\"");
    let (rows, skipped) = overview(&read_file("", unknown.as_bytes(), None).unwrap());
    assert!(rows.is_empty());
    assert_eq!(skipped, [("GitHub".to_owned(), OtpSkipReason::UnknownAlgorithm)]);
}

/// Capitals, the order and a column more make no difference, and a code is a link or a bare key.
#[test]
fn the_columns_of_a_password_manager_stand_in_any_order() {
    let file = format!(
        "\u{feff}ARCHIVED,notes,OtpAuth,Password,Colour,Username,Title,Favorite,Url\r\n\
         false,,{KEY},not-read,red,anna,First,false,\r\n\
         true,,{KEY},not-read,red,bob,Old,false,\r\n\
         true,,,not-read,red,carl,Old without a code,false,\r\n\
         false,,no key!,not-read,red,dora,Broken,false,\r\n\r\n"
    );
    let import = read_file("", file.as_bytes(), None).unwrap();
    assert_eq!(import.source(), OtpSource::OnePassword);
    let (rows, skipped) = overview(&import);
    // An archived one comes along too.
    let expected = [["First", "anna", ""], ["Old", "bob", ""]];
    assert_eq!(rows, expected.map(|row| row.map(str::to_owned)));
    assert_eq!(skipped, [("Broken".to_owned(), OtpSkipReason::BadKey)]);
}

#[test]
fn apple_passwords_gives_a_title_without_the_username_behind_it() {
    let file = format!(
        "Title,URL,Username,Password,Notes,OTPAuth\n\
         example.com (anna),,anna,not-read,,{KEY}\n\
         Work (shared),,bob,not-read,,{KEY}\n\
         (carl),,carl,not-read,,{KEY}\n\
         No name (),,,not-read,,{KEY}\n"
    );
    let (rows, _) = overview(&read_file("", file.as_bytes(), None).unwrap());
    let expected = [
        ["example.com", "anna", ""],
        ["Work (shared)", "bob", ""],
        ["(carl)", "carl", ""],
        ["No name ()", "", ""],
    ];
    assert_eq!(rows, expected.map(|row| row.map(str::to_owned)));
}

#[test]
fn the_group_of_keepassxc_is_the_last_name_of_its_path() {
    let file = format!(
        "Group,Title,Username,Password,URL,Notes,TOTP\n\
         Root,One,,,,,{KEY}\nRoot/Work,Two,,,,,{KEY}\nRoot/Work/Servers,Three,,,,,{KEY}\n"
    );
    let (rows, _) = overview(&read_file("", file.as_bytes(), None).unwrap());
    let expected = [["One", "", ""], ["Two", "", "Work"], ["Three", "", "Servers"]];
    assert_eq!(rows, expected.map(|row| row.map(str::to_owned)));
}

/// A row with a field too few or too many could have its password in the place of the name.
#[test]
fn a_password_manager_without_codes_or_with_a_torn_row_gives_nothing() {
    let header = "url,username,password,totp,extra,name,grouping,fav\n";
    let read = |rows: &str| read_file("", format!("{header}{rows}").as_bytes(), None).err();
    assert!(matches!(read(""), Some(OtpError::NothingFound)));
    assert!(matches!(
        read(",anna,not-read,,,Example Site,,0\n"),
        Some(OtpError::NothingFound)
    ));
    for row in [
        format!(",anna,not,read,{KEY},,Example Site,,0\n"),
        format!(",anna,{KEY},,Example Site,,0\n"),
        "https://example.com".to_owned(),
        ",anna,\"not-read".to_owned(),
    ] {
        assert!(matches!(read(&row), Some(OtpError::Damaged)), "{row}");
    }
}

/// The older file of Stratum has no check, but one that starts well was opened with the right password.
#[test]
fn an_old_stratum_file_that_is_damaged_inside_does_not_blame_the_password() {
    let mut bytes = include_bytes!("exports/stratum-old-locked.stratum").to_vec();
    bytes[52 + 48] ^= 1;
    assert!(matches!(read_file("", &bytes, Some(PASSWORD)), Err(OtpError::Damaged)));
    assert!(matches!(
        read_file("", &bytes, Some("wrong")),
        Err(OtpError::WrongPassword)
    ));
}

/// A right password never says that a good file is damaged, and a file that is damaged does not blame the password.
#[test]
fn a_locked_bitwarden_file_tells_wrong_from_damaged() {
    let text = include_str!("exports/bitwarden-locked.json");
    let read = |text: &str, password| read_file("", text.as_bytes(), password).err();
    // One byte of the large sealed text.
    let damaged = text.replacen("gIvstVCl", "gIvstVCm", 1);
    assert!(damaged != text);
    assert!(matches!(read(&damaged, Some(PASSWORD)), Some(OtpError::Damaged)));
    assert!(matches!(read(&damaged, Some("wrong")), Some(OtpError::WrongPassword)));
    // Numbers that no phone should count to are refused before a password is asked.
    for (good, bad) in [
        ("\"kdfIterations\": 6", "\"kdfIterations\": 21"),
        ("\"kdfMemory\": 32", "\"kdfMemory\": 1025"),
        ("\"kdfParallelism\": 4", "\"kdfParallelism\": 17"),
        ("\"kdfType\": 1", "\"kdfType\": 2"),
    ] {
        let changed = text.replacen(good, bad, 1);
        assert!(changed != text, "{bad}");
        assert!(matches!(read(&changed, None), Some(OtpError::Damaged)), "{bad}");
    }
}

/// The file of FreeOTP+ holds the counter of the next code.
#[test]
fn a_counter_code_of_freeotp_goes_on_where_it_was() {
    let import = read_file("", include_bytes!("exports/freeotp-counter.json"), None).unwrap();
    assert_eq!(import.source(), OtpSource::FreeOtp);
    assert!(import.skipped().is_empty());

    let folder = Folder::new();
    let vault = OtpVault::open(&folder.vault(), &new_vault_key(), &new_device_id()).unwrap();
    assert_eq!(vault.import(&import, &all(&import, &vault), true).unwrap().added, 1);
    let id = vault.snapshot().items[0].id.clone();
    assert_eq!(vault.next_counter_code(&id).unwrap().code, "287082");
    assert_eq!(vault.next_counter_code(&id).unwrap().code, "359152");
}

#[test]
fn every_sample_cut_short_gives_an_error_or_an_import() {
    for (name, source, bytes, password) in SAMPLES {
        // Another app's unlocked sample is read as its own source also with a wrong password at hand, and a locked one
        // answers WrongPassword; neither is taken for a locked export of andOTP. (could_be_locked itself is checked
        // over every sample, whole and cut, in the unit test in import/andotp.rs.)
        if source != OtpSource::AndOtp && password.is_none() {
            let import = read_file(name, bytes, Some("wrong")).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(import.source(), source, "{name}");
        }
        for tenth in 0..=10 {
            let cut = bytes.len() * tenth / 10;
            // An error and an import are both fine; a panic fails the test. A cut file is not held to its own
            // source: the start of an Ente export is a plain link, and PlainLinks answers for it.
            let _ = read_file(name, &bytes[..cut], password);
            let _ = read_file(name, &bytes[..cut], None);
        }
    }
}

#[test]
fn the_vault_and_a_backup_file_give_back_what_went_in() {
    let folder = Folder::new();
    let (path, key) = (folder.vault(), new_vault_key());
    let vault = OtpVault::open(&path, &key, &new_device_id()).unwrap();
    let code = OtpNewCode::from_key(KEY, OtpOptions::default()).unwrap();
    vault.add(&code, &details("GitHub"), false).unwrap();
    let counter = OtpOptions {
        kind: OtpKind::Hotp { counter: 1 },
        ..OtpOptions::default()
    };
    let bank = vault
        .add(&OtpNewCode::from_key(KEY, counter).unwrap(), &details("Bank"), false)
        .unwrap();
    assert_eq!(vault.next_counter_code(&bank).unwrap().code, "287082");
    let file = vault.make_backup("a long enough passphrase 2031").unwrap();
    let before = vault.snapshot().items;
    drop(vault);

    // The same file, the same key.
    let vault = OtpVault::open(&path, &key, &new_device_id()).unwrap();
    assert_eq!(vault.snapshot().items, before);
    assert_eq!(vault.next_counter_code(&bank).unwrap().code, "359152");
    drop(vault);

    // Another key never gives an empty list, and leaves the file alone.
    let bytes = fs::read(&path).unwrap();
    assert!(!bytes.windows(KEY.len()).any(|part| part == KEY.as_bytes()));
    assert!(!bytes.windows(20).any(|part| part == b"12345678901234567890"));
    assert!(matches!(
        OtpVault::open(&path, &new_vault_key(), &new_device_id()),
        Err(OtpError::WrongVaultKey)
    ));
    assert_eq!(fs::read(&path).unwrap(), bytes);

    // The backup file on a new phone.
    let phone = Folder::new();
    let vault = OtpVault::open(&phone.vault(), &new_vault_key(), &new_device_id()).unwrap();
    assert!(matches!(
        read_file("", &file, Some("another passphrase")),
        Err(OtpError::WrongPassword)
    ));
    let backup = read_file("", &file, Some("a long enough passphrase 2031")).unwrap();
    assert_eq!(vault.import(&backup, &all(&backup, &vault), true).unwrap().added, 2);
    let mut services: Vec<String> = vault.snapshot().items.into_iter().map(|item| item.service).collect();
    services.sort();
    assert_eq!(services, ["Bank", "GitHub"]);
    assert_eq!(vault.next_counter_code(&bank).unwrap().code, "359152");
}

#[test]
fn a_chosen_tile_is_kept_and_goes_along_in_a_backup_file() {
    let folder = Folder::new();
    let (path, key) = (folder.vault(), new_vault_key());
    let vault = OtpVault::open(&path, &key, &new_device_id()).unwrap();
    let code = OtpNewCode::from_key(KEY, OtpOptions::default()).unwrap();
    let id = vault.add(&code, &details("GitHub"), false).unwrap();
    let of_name = vault.snapshot().items.remove(0);
    assert_eq!((of_name.letter.as_str(), &of_name.tile), ("G", &OtpTile::default()));
    vault.make_backup("a long enough passphrase 2031").unwrap();
    vault.backup_saved().unwrap();
    assert_eq!(vault.backup_state().changed_since, 0);

    let tile = |letter: &str, tone: u8| OtpTile {
        letter: Some(letter.to_owned()),
        tone: Some(tone),
    };
    let family = "👨\u{200d}👩\u{200d}👧";
    vault.set_tile(&id, &tile(&format!(" {family} "), 8)).unwrap();
    assert_eq!(vault.backup_state().changed_since, 1);
    let file = vault.make_backup("a long enough passphrase 2031").unwrap();
    // Refused, and the choice stays.
    assert!(vault.set_tile(&id, &tile(&"G".repeat(33), 1)).is_err());
    assert!(vault.set_tile(&id, &tile("\u{7}", 1)).is_err());
    drop(vault);

    let vault = OtpVault::open(&path, &key, &new_device_id()).unwrap();
    let item = vault.snapshot().items.remove(0);
    assert_eq!((item.letter.as_str(), item.tone), (family, 8));
    assert_eq!(item.tile, tile(family, 8));

    // The backup file on a new phone.
    let phone = Folder::new();
    let other = OtpVault::open(&phone.vault(), &new_vault_key(), &new_device_id()).unwrap();
    let backup = read_file("", &file, Some("a long enough passphrase 2031")).unwrap();
    other.import(&backup, &all(&backup, &other), true).unwrap();
    assert_eq!(other.snapshot().items.remove(0).tile, tile(family, 8));

    // Nothing chosen: those of the name again. A colour that does not exist counts as not chosen.
    vault.set_tile(&id, &tile("", 9)).unwrap();
    let item = vault.snapshot().items.remove(0);
    assert_eq!(
        (item.letter, item.tone, item.tile),
        (of_name.letter, of_name.tone, OtpTile::default())
    );
}

#[test]
fn the_list_of_links_is_read_back_with_every_field() {
    let folder = Folder::new();
    let vault = OtpVault::open(&folder.vault(), &new_vault_key(), &new_device_id()).unwrap();
    assert!(matches!(vault.export_links(), Err(OtpError::NothingFound)));

    let time = |period_secs, algorithm, digits| OtpOptions {
        kind: OtpKind::Totp { period_secs },
        algorithm,
        digits,
    };
    let counter = OtpOptions {
        kind: OtpKind::Hotp { counter: 7 },
        ..OtpOptions::default()
    };
    let (long_service, long_account) = ("é".repeat(300), "a".repeat(300));
    let codes: [(&str, OtpOptions, &str, &str, bool); 6] = [
        (KEY, OtpOptions::default(), "Smith, Jones & Co", "anna, work", false),
        (
            "JBSWY3DPEHPK3PXP",
            time(60, OtpAlgorithm::Sha256, 8),
            "Bank: savings",
            "anna: joint",
            false,
        ),
        (
            "MFRGGZDFMZTWQ2LK",
            time(15, OtpAlgorithm::Sha512, 7),
            "Bees 🐝",
            "🐝 anna+bees@example.com",
            true,
        ),
        ("NBSWY3DPFQQHO33S", counter, "Door: back", "", false),
        // Both names as long as they can be.
        (
            "KRUGS4ZANFZSAYJA",
            OtpOptions::default(),
            &long_service,
            &long_account,
            false,
        ),
        ("ORSXG5BAONSWG4TF", OtpOptions::default(), "Thrown away", "anna", false),
    ];
    let mut ids = Vec::new();
    for (key, options, service, account, favorite) in codes {
        let code = OtpNewCode::from_key(key, options).unwrap();
        let details = OtpDetails {
            service: service.to_owned(),
            account: account.to_owned(),
            favorite,
            ..OtpDetails::default()
        };
        ids.push(vault.add(&code, &details, false).unwrap());
    }
    let thrown_away = ids.pop().unwrap();
    vault.move_to_trash(std::slice::from_ref(&thrown_away)).unwrap();

    let list = vault.export_links().unwrap();
    assert_eq!(list.last(), Some(&b'\n'));
    assert_eq!(list.iter().filter(|&&byte| byte == b'\n').count(), ids.len());

    let phone = Folder::new();
    let other = OtpVault::open(&phone.vault(), &new_vault_key(), &new_device_id()).unwrap();
    let import = read_file("", &list, None).unwrap();
    assert_eq!(import.source(), OtpSource::PlainLinks);
    assert!(import.skipped().is_empty());
    let added = other.import(&import, &all(&import, &other), false).unwrap().added;
    assert_eq!(added as usize, ids.len());

    let before = vault.snapshot().items;
    let after = other.snapshot().items;
    assert_eq!(after.len(), before.len());
    // The favourite stands first in the list, so also first in the file.
    assert_eq!(before[0].service, "Bees 🐝");
    for (before, after) in before.iter().zip(&after) {
        assert_eq!(after.service, before.service);
        assert_eq!(after.account, before.account);
        // The list of another app holds the counter of the code it showed last: a list is read one further.
        let kind = match before.options.kind {
            OtpKind::Hotp { counter } => OtpKind::Hotp { counter: counter + 1 },
            kind @ OtpKind::Totp { .. } => kind,
        };
        assert_eq!(after.options.kind, kind);
        assert_eq!(after.options.algorithm, before.options.algorithm);
        assert_eq!(after.options.digits, before.options.digits);
        let key = vault.setup_key(&before.id).unwrap().key;
        assert_eq!(other.setup_key(&after.id).unwrap().key, key);
    }
}
