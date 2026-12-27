//! The fixed values were made outside this crate, from the words of the contract.

use super::*;
use crate::piece_seal::seal_version_chunk;

const MIB: u64 = 1024 * 1024;

fn keys() -> LinkKeys {
    LinkKeys::derive(&MasterKey::from_bytes([1; 32]))
}

fn link() -> Uuid {
    Uuid::from_bytes([0x11; 16])
}

fn label() -> Label {
    Label {
        name: "Zoë & co".into(),
        group: true,
        thread: [2; 16],
        message: [3; 16],
    }
}

fn received() -> Received {
    Received {
        name: "IMG_4021.jpg".into(),
        mime: "image/jpeg".into(),
        size: 5_000_000,
        from: "Anna".into(),
        chat: "Zoë & co".into(),
        thread: [2; 16],
        message: [3; 16],
        at_ms: 1_798_000_000_000,
        drive: DriveRef {
            link: link(),
            secret: [4; 32],
            file: Uuid::from_bytes([0x55; 16]),
            key: [6; 32],
            version: [7; 12],
            chunk: 4 * MIB as u32,
            size: 5_000_000,
            kept: false,
        },
    }
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn the_keys_and_the_ids_are_fixed() {
    let keys = keys();
    assert_eq!(
        hex::encode(keys.label_key()),
        "5a51db181c037783f3b98f63517efeb6b9abeed60e92e7b6c6d84cd7afd9752f"
    );
    assert_eq!(
        hex::encode(keys.list_key()),
        "e7fe5b428c22127778e79be91b1dbc3cefdf77e6544938cfea557c018132e3d5"
    );
    assert_eq!(
        hex::encode(received_id(&keys, &link())),
        "034a2bc45dcdc9e83a95c05fbab94ebe"
    );
    assert_eq!(
        hex::encode(hash(&[4; 32])),
        "9f4fb68f3e1dac82202f9aa581ce0bbf1f765df0e9ac3c8c57e20f685abab8ed"
    );
    let again = LinkKeys::from_bytes(*keys.label_key(), *keys.list_key());
    assert_eq!(received_id(&again, &link()), received_id(&keys, &link()));
}

#[test]
fn a_label_has_its_fixed_bytes_and_opens() {
    let plain = write_label(&label());
    assert_eq!(
        hex::encode(&*plain),
        "a5617601646e616d65695a6fc3ab202620636f6567726f7570f5667468726561645002020202020202020202020202020202676d6573736167655003030303030303030303030303030303"
    );
    let aad = aad(LABEL_INFO, link().as_bytes());
    let sealed = seal(&keys().label, &aad, plain, &[LABEL_SIZE], &[8; 12]).unwrap();
    assert_eq!(sealed.len(), LABEL_SIZE);
    assert_eq!(
        digest(&sealed),
        "102a7407c2c2398350dbee8765dd4c6b5dcedd288984ebbb1c0edb019d09125c"
    );
    assert_eq!(open_label(&keys(), &link(), &sealed).unwrap(), label());
    assert!(open_label(&keys(), &Uuid::from_bytes([0x12; 16]), &sealed).is_err());
}

#[test]
fn a_received_row_has_its_fixed_bytes_and_opens() {
    let (keys, row) = (keys(), received());
    let plain = write_received(&row);
    assert_eq!(
        digest(&plain),
        "8df6bb44caa466290b4d2c7db98bde43425b546081bb0be0ffc97ff5b191d66b"
    );
    let id = received_id(&keys, &link());
    let key = subkey(keys.list_key(), RECEIVED_SEAL_INFO);
    let sealed = seal(&key, &aad(RECEIVED_INFO, &id), plain, &RECEIVED_SIZES, &[8; 12]).unwrap();
    assert_eq!(sealed.len(), 512);
    assert_eq!(
        digest(&sealed),
        "9395effbd0461b3c74822f0ee0848e0854b24ae115fac117d409dfd925dfdd12"
    );
    assert_eq!(open_received(&keys, &id, &sealed).unwrap(), row);
    assert!(open_received(&keys, &[0; 16], &sealed).is_err());
}

#[test]
fn the_longest_names_fit_and_are_cut() {
    let long = "🐝".repeat(300);
    let sealed = seal_label(
        &keys(),
        &link(),
        &Label {
            name: long.clone(),
            ..label()
        },
    )
    .unwrap();
    assert_eq!(sealed.len(), LABEL_SIZE);
    assert_eq!(open_label(&keys(), &link(), &sealed).unwrap().name, "🐝".repeat(60));

    let mut row = received();
    row.name.clone_from(&long);
    row.mime.clone_from(&long);
    row.from.clone_from(&long);
    row.chat = long;
    row.at_ms = u64::MAX;
    let sealed = seal_received(&keys(), &row).unwrap();
    assert_eq!(sealed.len(), 2048);
    let opened = open_received(&keys(), &received_id(&keys(), &link()), &sealed).unwrap();
    assert_eq!(opened.name.chars().count(), 120);
    assert_eq!(opened.from.chars().count(), 40);
    assert_eq!(opened.chat.chars().count(), 60);
}

#[test]
fn a_new_key_is_passed_over_and_another_form_is_refused() {
    let write = |form: u64, twice: bool| {
        let mut out = Writer::new(LABEL_SIZE);
        out.map(if twice { 7 } else { 6 });
        // Another order than ours, and a map nobody knows yet.
        out.bytes("message", &[3; 16]);
        out.key("later");
        out.map(1);
        out.bool("on", true);
        out.bool("group", true);
        out.text("name", "Zoë & co");
        out.bytes("thread", &[2; 16]);
        out.uint("v", form);
        if twice {
            out.uint("v", form);
        }
        let aad = aad(LABEL_INFO, link().as_bytes());
        seal(&keys().label, &aad, out.done(), &[LABEL_SIZE], &random_nonce()).unwrap()
    };
    assert_eq!(open_label(&keys(), &link(), &write(1, false)).unwrap(), label());
    assert!(open_label(&keys(), &link(), &write(2, false)).is_err());
    assert!(open_label(&keys(), &link(), &write(1, true)).is_err());
}

#[test]
fn pieces_lie_behind_each_other_and_open_only_in_their_place() {
    let mut drive = received().drive.clone();
    let chunk = 4 * MIB;
    assert_eq!(drive.pieces().unwrap(), 2);
    assert_eq!(drive.piece_range(0).unwrap(), 0..chunk + 28);
    assert_eq!(drive.piece_range(1).unwrap(), chunk + 28..5_000_000 + 56);
    assert!(drive.piece_range(2).is_err());
    drive.size = 2 * chunk;
    assert_eq!(drive.pieces().unwrap(), 2);
    drive.size = 0;
    assert_eq!(drive.piece_range(0).unwrap(), 0..28);

    drive.size = 5;
    let (key, file) = (FileKey::from_bytes(drive.key), drive.file.to_string());
    let sealed = seal_version_chunk(&key, &file, &drive.version, 0, true, b"piece", None).unwrap();
    assert_eq!(drive.open_piece(0, &sealed).unwrap().as_slice(), b"piece");
    // Of another version, and longer than the message says.
    let other = seal_version_chunk(&key, &file, &[1; 12], 0, true, b"piece", None).unwrap();
    assert!(drive.open_piece(0, &other).is_err());
    drive.size = 4;
    assert!(drive.open_piece(0, &sealed).is_err());
    drive.chunk = 1;
    assert!(drive.pieces().is_err());
}
