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
    OtpAlgorithm, OtpDetails, OtpError, OtpImport, OtpKind, OtpNewCode, OtpOptions, OtpSource, new_device_id,
    new_vault_key, read_file,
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

#[test]
fn every_export_gives_its_code() {
    let files: [(&str, OtpSource, &[u8], Option<&str>); 8] = [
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
    ];
    for (name, source, bytes, password) in files {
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
