//! The items in the keychain group our apps share, one pair for each app: the card, which every app
//! of ours reads without a question, and the handover, which comes out only after Touch ID or the
//! password. macOS removes the handover when the password of the Mac is turned off.
use std::ffi::c_void;
use std::ptr;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, CFTypeRef, OSStatus, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::{CFString, CFStringRef};
use objc2::rc::Retained;
use objc2_local_authentication::LAContext;
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::passwords::AccessControlOptions;
use security_framework_sys::base::{errSecItemNotFound, errSecSuccess};
use security_framework_sys::item::{
    kSecAttrAccessControl, kSecAttrAccessGroup, kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
    kSecClassGenericPassword, kSecMatchLimit, kSecMatchLimitAll, kSecReturnAttributes, kSecReturnData,
    kSecUseAuthenticationContext, kSecUseDataProtectionKeychain, kSecValueData,
};
use security_framework_sys::keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate};

use crate::card::{Card, origin};

const GROUP: &str = "R8352WDJJR.io.beebeeb.shared";
pub(crate) const CARD: &str = "io.beebeeb.account.offer";
pub(crate) const HANDOVER: &str = "io.beebeeb.account.offer.secret";

// Not in security-framework-sys.
pub(crate) const ERR_SEC_USER_CANCELED: OSStatus = -128;
const ERR_SEC_INTERACTION_NOT_ALLOWED: OSStatus = -25308;
const ERR_SEC_DECODE: OSStatus = -26275;

type Pair = (CFString, CFType);

/// The cards of our other apps for the server of `api`, the newest first.
pub(crate) fn cards(own_app: &str, api: &str) -> Vec<Card> {
    let Some(origin) = origin(api) else { return Vec::new() };
    let mut question = item(CARD, None);
    question.push(yes(unsafe { kSecReturnAttributes }));
    question.push((
        constant(unsafe { kSecMatchLimit }),
        constant(unsafe { kSecMatchLimitAll }).into_CFType(),
    ));
    let Some(rows) = copy(&question).ok().and_then(|rows| rows.downcast_into::<CFArray>()) else {
        return Vec::new();
    };
    let mut cards: Vec<Card> = rows
        .iter()
        .filter_map(|row| account_of(*row))
        .filter(|app| app != own_app)
        .filter_map(|app| read_card(&app).ok())
        .filter(|card| card.origin == origin)
        .collect();
    cards.sort_by(|a, b| b.at.total_cmp(&a.at));
    cards
}

/// The bundle id in one row of a list of items.
fn account_of(row: *const c_void) -> Option<String> {
    // SAFETY: a value of the array the keychain gave, which lives as long as the array.
    let row = unsafe { CFType::wrap_under_get_rule(row) }.downcast_into::<CFDictionary>()?;
    let account = row.find(unsafe { kSecAttrAccount }.cast::<c_void>())?;
    // SAFETY: a value of that dictionary.
    let account = unsafe { CFType::wrap_under_get_rule(*account) }.downcast_into::<CFString>()?;
    Some(account.to_string())
}

/// The card of one app. One that can't be read, or that names another app, is not there.
pub(crate) fn read_card(app: &str) -> Result<Card, OSStatus> {
    let mut question = item(CARD, Some(app));
    question.push(yes(unsafe { kSecReturnData }));
    copy(&question)?
        .downcast_into::<CFData>()
        .and_then(|data| serde_json::from_slice::<Card>(data.bytes()).ok())
        .filter(|card| card.app == app)
        .ok_or(errSecItemNotFound)
}

/// Whether there is something to continue with, without asking for it.
pub(crate) fn has_handover(app: &str) -> bool {
    // SAFETY: a new context.
    let silent = unsafe {
        let context = LAContext::new();
        context.setInteractionNotAllowed(true);
        context
    };
    let mut question = handover_question(app, &silent);
    question.push(yes(unsafe { kSecReturnAttributes }));
    match copy(&question) {
        Ok(_) => true,
        Err(status) => status == ERR_SEC_INTERACTION_NOT_ALLOWED,
    }
}

/// The handover of one app, with the question of `context` on the screen. Blocks until it is answered.
/// The buffer is of the keychain and can't be wiped: read it and let it go.
pub(crate) fn read_handover(app: &str, context: &Retained<LAContext>) -> Result<CFData, OSStatus> {
    let mut question = handover_question(app, context);
    question.push(yes(unsafe { kSecReturnData }));
    copy(&question)?.downcast_into::<CFData>().ok_or(ERR_SEC_DECODE)
}

fn handover_question(app: &str, context: &Retained<LAContext>) -> Vec<Pair> {
    let mut question = item(HANDOVER, Some(app));
    // SAFETY: an Objective-C object is retained and released by Core Foundation like its own.
    let context = unsafe { CFType::wrap_under_get_rule(Retained::as_ptr(context).cast::<c_void>()) };
    question.push((constant(unsafe { kSecUseAuthenticationContext }), context));
    question
}

pub(crate) fn add(service: &str, app: &str, value: &CFData, when: ProtectionMode, who: AccessControlOptions) -> bool {
    let Ok(access) = SecAccessControl::create_with_protection(Some(when), who.bits()) else {
        return false;
    };
    let mut new = item(service, Some(app));
    new.push((constant(unsafe { kSecAttrAccessControl }), access.into_CFType()));
    new.push((constant(unsafe { kSecValueData }), value.as_CFType()));
    let new = CFDictionary::from_CFType_pairs(&new);
    // SAFETY: a live dictionary; no result is asked for.
    unsafe { SecItemAdd(new.as_concrete_TypeRef(), ptr::null_mut()) == errSecSuccess }
}

/// Writes a card that stands there already.
pub(crate) fn rewrite_card(card: &Card) {
    let Ok(shown) = serde_json::to_vec(card) else { return };
    let old = CFDictionary::from_CFType_pairs(&item(CARD, Some(&card.app)));
    let new = CFDictionary::from_CFType_pairs(&[(constant(unsafe { kSecValueData }), CFData::from_buffer(&shown))]);
    // SAFETY: two live dictionaries.
    unsafe { SecItemUpdate(old.as_concrete_TypeRef(), new.as_concrete_TypeRef()) };
}

/// Removes both items of one app, what opens the account first.
pub(crate) fn clear(app: &str) {
    for service in [HANDOVER, CARD] {
        let gone = CFDictionary::from_CFType_pairs(&item(service, Some(app)));
        // SAFETY: a live dictionary. What was not there is gone as well.
        unsafe { SecItemDelete(gone.as_concrete_TypeRef()) };
    }
}

/// What the keychain has for a question.
fn copy(question: &[Pair]) -> Result<CFType, OSStatus> {
    let question = CFDictionary::from_CFType_pairs(question);
    let mut answer: CFTypeRef = ptr::null();
    // SAFETY: a live dictionary and a place for the answer, which is ours to release.
    unsafe {
        let status = SecItemCopyMatching(question.as_concrete_TypeRef(), &mut answer);
        if status != errSecSuccess {
            return Err(status);
        }
        if answer.is_null() {
            return Err(errSecItemNotFound);
        }
        Ok(CFType::wrap_under_create_rule(answer))
    }
}

/// What names an item in every call: always the data protection keychain, the shared group, not
/// synced. Without `app` the items of all apps.
fn item(service: &str, app: Option<&str>) -> Vec<Pair> {
    let mut pairs = vec![
        (
            constant(unsafe { kSecClass }),
            constant(unsafe { kSecClassGenericPassword }).into_CFType(),
        ),
        (
            constant(unsafe { kSecAttrService }),
            CFString::new(service).into_CFType(),
        ),
        (
            constant(unsafe { kSecAttrAccessGroup }),
            CFString::new(GROUP).into_CFType(),
        ),
        (
            constant(unsafe { kSecAttrSynchronizable }),
            CFBoolean::false_value().into_CFType(),
        ),
        yes(unsafe { kSecUseDataProtectionKeychain }),
    ];
    if let Some(app) = app {
        pairs.push((constant(unsafe { kSecAttrAccount }), CFString::new(app).into_CFType()));
    }
    pairs
}

fn yes(name: CFStringRef) -> Pair {
    (constant(name), CFBoolean::true_value().into_CFType())
}

/// One of the constants of the Security framework, which are there as long as the process.
fn constant(name: CFStringRef) -> CFString {
    // SAFETY: only called with those constants.
    unsafe { CFString::wrap_under_get_rule(name) }
}
