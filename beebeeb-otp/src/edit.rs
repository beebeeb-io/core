//! Changes to codes and groups. Every change counts one edit on each record it touches, and none on the others.

use std::collections::{BTreeMap, BTreeSet};

use crate::OtpError;
use crate::import::ParsedCode;
use crate::item::{
    Bytes, Deletion, GroupBody, ItemBody, MAX_EARLIER, MAX_RECORDS, MAX_SITES, OtpDetails, OtpEarlier, OtpOptions,
    OtpTextField, OtpTile, Secret, StoredGroup, StoredItem, TextTimes, VaultData, clean_line, clean_note, key_between,
    keys, new_id,
};
use crate::new_code::OtpNewCode;
use crate::time::now_ms;
use crate::vault::{OtpVault, live, live_mut};

impl OtpVault {
    /// Saves a new code and gives its id. `AlreadyHere` when we have it (`is_same_code`), on the list or in the
    /// Trash, unless `even_if_known`. `restore` takes it out of the Trash.
    pub fn add(&self, code: &OtpNewCode, details: &OtpDetails, even_if_known: bool) -> Result<String, OtpError> {
        let mut details = details.cleaned();
        if details.service.is_empty() {
            return Err(OtpError::NameMissing);
        }
        self.with_data(|data| {
            let now = now_ms();
            let options = code.options();
            let known = data
                .items
                .iter()
                .filter(|item| {
                    !even_if_known
                        && is_same_code(
                            &item.body,
                            &details.service,
                            &details.account,
                            code.secret().bytes(),
                            &options,
                        )
                })
                .min_by_key(|item| item.in_trash());
            if let Some(known) = known {
                return Err(OtpError::AlreadyHere { id: known.id.clone() });
            }
            details.group_id = details.group_id.take().filter(|id| data.group(id).is_ok());
            let body = ItemBody::new(
                &details,
                code.issuer(),
                options,
                code.secret().clone(),
                String::new(),
                now,
            );
            insert(data, new_id(), body, now)
        })
    }

    pub fn edit(&self, id: &str, details: &OtpDetails) -> Result<(), OtpError> {
        let details = details.cleaned();
        if details.service.is_empty() {
            return Err(OtpError::NameMissing);
        }
        self.with_data(|data| {
            changeable(data, id)?;
            put_details(data, id, &details, now_ms())
        })
    }

    /// The code goes to the end of its new part of the list.
    pub fn set_favorite(&self, id: &str, on: bool) -> Result<(), OtpError> {
        self.with_data(|data| {
            if changeable(data, id)?.body.favorite == on {
                return Ok(());
            }
            let now = now_ms();
            let position = end_place(data, on, id, now);
            let item = live_mut(data, id)?;
            item.body.favorite = on;
            item.body.position = position;
            item.edited(now);
            Ok(())
        })
    }

    /// The letter and the colour of the tile; nothing chosen gives those of the name back.
    pub fn set_tile(&self, id: &str, tile: &OtpTile) -> Result<(), OtpError> {
        let tile = tile.cleaned()?;
        self.with_data(|data| {
            let item = changeable(data, id)?;
            if item.body.set_tile(&tile) {
                item.edited(now_ms());
            }
            Ok(())
        })
    }

    /// Puts a code behind another one of its part of the list (favourites or the rest). A code of the other part as
    /// `after` means the edge of its own part that is nearest to it.
    pub fn move_item(&self, id: &str, after: Option<&str>) -> Result<(), OtpError> {
        self.with_data(|data| {
            let favorite = changeable(data, id)?.body.favorite;
            if after == Some(id) {
                return Ok(());
            }
            let (order, from) = without(part(data, favorite), id);
            let to = match after {
                None => 0,
                Some(after) => {
                    live(data, after)?;
                    match order.iter().position(|(other, _)| other == after) {
                        Some(index) => index + 1,
                        None if favorite => order.len(),
                        None => 0,
                    }
                }
            };
            if from == Some(to) {
                return Ok(());
            }
            let now = now_ms();
            let position = place_item(data, &order, id, to, now);
            let item = live_mut(data, id)?;
            item.body.position = position;
            item.edited(now);
            Ok(())
        })
    }

    /// Remembers where AutoFill used a code: a host name, or the address it is in. What holds no host name is ignored,
    /// and so is one for a code that a newer version changed: filling in a code never fails on this.
    pub fn remember_site(&self, id: &str, site: &str) -> Result<(), OtpError> {
        let Some(host) = host_name(site) else {
            return Ok(());
        };
        self.with_data(|data| {
            let item = live_mut(data, id)?;
            if item.is_newer() {
                return Ok(());
            }
            let sites = &mut item.body.sites;
            if sites.contains(&host) {
                return Ok(());
            }
            // The oldest makes room.
            let too_many = (sites.len() + 1).saturating_sub(MAX_SITES);
            sites.drain(..too_many);
            sites.push(host);
            item.edited(now_ms());
            Ok(())
        })
    }

    /// Puts an earlier text back in its field, and takes only this one off the list of earlier texts.
    pub fn use_earlier(&self, id: &str, earlier: &OtpEarlier) -> Result<(), OtpError> {
        self.with_data(|data| {
            let item = changeable(data, id)?;
            let index = item
                .body
                .earlier
                .iter()
                .position(|known| known == earlier)
                .ok_or(OtpError::NotFound)?;
            let now = now_ms();
            item.body.earlier.remove(index);
            item.set_text(earlier.field, &earlier.text, now);
            item.edited(now);
            Ok(())
        })
    }

    pub fn clear_earlier(&self, id: &str) -> Result<(), OtpError> {
        self.with_data(|data| {
            let item = changeable(data, id)?;
            if !item.body.earlier.is_empty() {
                item.body.earlier.clear();
                item.edited(now_ms());
            }
            Ok(())
        })
    }

    /// Makes a group at the end of the list and gives its id.
    pub fn add_group(&self, name: &str) -> Result<String, OtpError> {
        self.with_data(|data| insert_group(data, name, now_ms()))
    }

    pub fn rename_group(&self, id: &str, name: &str) -> Result<(), OtpError> {
        let name = clean_line(name);
        if name.is_empty() {
            return Err(OtpError::NameMissing);
        }
        self.with_data(|data| {
            if changeable_group(data, id)?.body.name == name {
                return Ok(());
            }
            let lower = name.to_lowercase();
            if data
                .groups
                .iter()
                .any(|group| group.id != id && group.body.name.to_lowercase() == lower)
            {
                return Err(OtpError::GroupExists);
            }
            let now = now_ms();
            let group = data.group_mut(id)?;
            group.body.name = name;
            // Always later than before, also with a clock that was set back, and never 0.
            group.body.name_time = now.max(group.body.name_time.saturating_add(1));
            group.edited(now);
            Ok(())
        })
    }

    /// Puts a group behind another one; `None` is the top.
    pub fn move_group(&self, id: &str, after: Option<&str>) -> Result<(), OtpError> {
        self.with_data(|data| {
            changeable_group(data, id)?;
            if after == Some(id) {
                return Ok(());
            }
            let (order, from) = without(group_order(data), id);
            let to = match after {
                None => 0,
                Some(after) => order
                    .iter()
                    .position(|(other, _)| other == after)
                    .map(|index| index + 1)
                    .ok_or(OtpError::NotFound)?,
            };
            if from == Some(to) {
                return Ok(());
            }
            let now = now_ms();
            let position = place_group(data, &order, id, to, now);
            let group = data.group_mut(id)?;
            group.body.position = position;
            group.edited(now);
            Ok(())
        })
    }

    /// The codes in it stay, without a group; those in the Trash too. A code that a newer version changed keeps the id
    /// of the group that is gone, and is shown without one.
    pub fn delete_group(&self, id: &str) -> Result<(), OtpError> {
        self.with_data(|data| {
            let index = data
                .groups
                .iter()
                .position(|group| group.id == id)
                .ok_or(OtpError::NotFound)?;
            let group = data.groups.remove(index);
            leave_deletion(data, group.id, group.sync);
            let now = now_ms();
            for item in &mut data.items {
                if item.body.group_id.as_deref() == Some(id) && !item.is_newer() {
                    item.body.group_id = None;
                    item.edited(now);
                }
            }
            Ok(())
        })
    }

    /// Puts codes in a group, or in none. Codes that are gone meanwhile are left out. `NewerVersion`, and
    /// nothing changes, when a newer version changed one of them.
    pub fn set_group(&self, ids: &[String], group_id: Option<&str>) -> Result<(), OtpError> {
        self.with_data(|data| {
            if let Some(group_id) = group_id {
                data.group(group_id)?;
            }
            let is_newer = |item: &StoredItem| item.is_newer() && !item.in_trash() && ids.contains(&item.id);
            if data.items.iter().any(is_newer) {
                return Err(OtpError::NewerVersion);
            }
            let now = now_ms();
            change_items(
                data,
                ids,
                |item| !item.in_trash(),
                |item| {
                    if item.body.group_id.as_deref() != group_id {
                        item.body.group_id = group_id.map(str::to_owned);
                        item.edited(now);
                    }
                },
            )
        })
    }
}

/// A code outside the Trash that this version may change: `NewerVersion` when a newer one saved it in a form we cannot
/// read, because then a change here would never reach the account.
fn changeable<'a>(data: &'a mut VaultData, id: &str) -> Result<&'a mut StoredItem, OtpError> {
    let item = live_mut(data, id)?;
    if item.is_newer() {
        return Err(OtpError::NewerVersion);
    }
    Ok(item)
}

/// As `changeable`, for a group.
fn changeable_group<'a>(data: &'a VaultData, id: &str) -> Result<&'a StoredGroup, OtpError> {
    let group = data.group(id)?;
    if group.is_newer() {
        return Err(OtpError::NewerVersion);
    }
    Ok(group)
}

/// Whether a code is the one with this key, these options and these names. The counter does not count.
/// The same key under another name is another code to a person.
pub(crate) fn is_same_code(body: &ItemBody, service: &str, account: &str, secret: &[u8], options: &OtpOptions) -> bool {
    body.service == service && body.account == account && body.same_code(secret, options)
}

/// Adds one code of an export at the end of its part of the list, whether it is known or not, and gives its id.
/// For use inside `with_data`. The id of our own backup file is kept when it is free here, and so are the times of its
/// changes: what is newer on the account then stays newer. A code from the Trash of the other app comes into ours, with
/// all its days left.
pub(crate) fn add_parsed(
    data: &mut VaultData,
    code: &ParsedCode,
    group_id: Option<String>,
    now_ms: i64,
) -> Result<String, OtpError> {
    let ours = code.ours.as_ref();
    let issuer = match ours {
        Some(ours) => &ours.issuer,
        None if code.issuer.is_empty() => &code.service,
        None => &code.issuer,
    };
    let mut body = ItemBody::new(
        &code.details(group_id),
        issuer,
        code.options,
        Secret::new(code.secret.clone()),
        String::new(),
        now_ms,
    );
    body.trashed_at_ms = code.trashed_at_ms.map(|_| now_ms);
    let mut id = new_id();
    if let Some(ours) = ours {
        for host in ours.sites.iter().filter_map(|site| host_name(site)) {
            if body.sites.len() < MAX_SITES && !body.sites.contains(&host) {
                body.sites.push(host);
            }
        }
        if (1..=now_ms).contains(&ours.created_at_ms) {
            body.created_at_ms = ours.created_at_ms;
        }
        if (1..=now_ms).contains(&ours.changed_at_ms) {
            // A little older: the places are new here, and what the account has with the same time goes first.
            body.changed_at_ms = (ours.changed_at_ms - 1).max(1);
        }
        body.text_times = TextTimes {
            service: ours.text_times.service.clamp(0, now_ms),
            account: ours.text_times.account.clamp(0, now_ms),
            note: ours.text_times.note.clamp(0, now_ms),
        };
        body.extra.clone_from(&ours.extra);
        body.earlier = ours
            .earlier
            .iter()
            .take(MAX_EARLIER)
            .map(|earlier| OtpEarlier {
                field: earlier.field,
                text: match earlier.field {
                    OtpTextField::Note => clean_note(&earlier.text),
                    OtpTextField::Service | OtpTextField::Account => clean_line(&earlier.text),
                },
                at_ms: earlier.at_ms,
            })
            .collect();
        if is_free_id(data, &ours.id) {
            id.clone_from(&ours.id);
        }
    }
    insert(data, id, body, now_ms)
}

/// Makes a group at the end of the list and gives its id. For use inside `with_data`.
pub(crate) fn insert_group(data: &mut VaultData, name: &str, now_ms: i64) -> Result<String, OtpError> {
    let name = clean_line(name);
    if name.is_empty() {
        return Err(OtpError::NameMissing);
    }
    if data.group_named(&name).is_some() {
        return Err(OtpError::GroupExists);
    }
    if data.record_count() >= MAX_RECORDS {
        return Err(OtpError::TooMany);
    }
    let id = new_id();
    let position = match data.end_group_position() {
        Some(position) => position,
        None => {
            let order = group_order(data);
            place_group(data, &order, &id, order.len(), now_ms)
        }
    };
    data.groups
        .push(StoredGroup::new(id.clone(), GroupBody::new(&name, position, now_ms)));
    Ok(id)
}

/// Makes a group of our own backup file as `insert_group` does. It keeps its id when that is free here, and its times.
pub(crate) fn insert_our_group(
    data: &mut VaultData,
    id: &str,
    ours: &GroupBody,
    now_ms: i64,
) -> Result<String, OtpError> {
    let is_free = is_free_id(data, id);
    let made = insert_group(data, &ours.name, now_ms)?;
    let group = data.group_mut(&made)?;
    if (1..=now_ms).contains(&ours.created_at_ms) {
        group.body.created_at_ms = ours.created_at_ms;
    }
    if (1..=now_ms).contains(&ours.changed_at_ms) {
        // As for the codes: the same group on the account keeps its own place.
        group.body.changed_at_ms = (ours.changed_at_ms - 1).max(1);
    }
    group.body.name_time = ours.name_time.clamp(0, now_ms);
    group.body.extra.clone_from(&ours.extra);
    if is_free {
        id.clone_into(&mut group.id);
    }
    Ok(group.id.clone())
}

/// Changes the codes with these ids that `fits` accepts. A sync can have taken some away since the person chose them:
/// those are left out, and only when none is left this is `NotFound`.
pub(crate) fn change_items(
    data: &mut VaultData,
    ids: &[String],
    fits: impl Fn(&StoredItem) -> bool,
    mut change: impl FnMut(&mut StoredItem),
) -> Result<(), OtpError> {
    let ids: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
    let mut found = ids.is_empty();
    for item in &mut data.items {
        if ids.contains(item.id.as_str()) && fits(item) {
            found = true;
            change(item);
        }
    }
    if found { Ok(()) } else { Err(OtpError::NotFound) }
}

/// Remembers for the next sync that a record is gone, unless the account never heard of it.
pub(crate) fn leave_deletion(data: &mut VaultData, id: String, sync: Bytes) {
    if !sync.is_empty() {
        data.sync.deletions.push(Deletion {
            id,
            sync,
            into: None,
            record: None,
        });
    }
}

/// `TooMany` when a change made more records than an account holds. More than that from before it may stay: two phones
/// that met can have them.
pub(crate) fn still_fits(data: &VaultData, before: usize) -> Result<(), OtpError> {
    let now = data.record_count();
    if now > before && now > MAX_RECORDS {
        return Err(OtpError::TooMany);
    }
    Ok(())
}

/// The host of an address, in lower case: without scheme, user, port, path and the dot at the end.
fn host_name(site: &str) -> Option<String> {
    let site = site.trim();
    let site = site.split_once("://").map_or(site, |(_, rest)| rest);
    let site = site.split(['/', '?', '#']).next()?;
    let site = site.rsplit('@').next()?;
    let site = site.split(':').next()?;
    let host = site.trim_end_matches('.').to_lowercase();
    let is_host = !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '.' | '_'));
    is_host.then_some(host)
}

/// Whether a record from a backup file can have this id: it is one of ours, and nothing here has or had it.
pub(crate) fn is_free_id(data: &VaultData, id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id)
        && data.item(id).is_err()
        && data.group(id).is_err()
        && data.sync.others.iter().all(|other| other.id != id)
        && data.sync.deletions.iter().all(|deletion| deletion.id != id)
}

fn insert(data: &mut VaultData, id: String, mut body: ItemBody, now_ms: i64) -> Result<String, OtpError> {
    if data.record_count() >= MAX_RECORDS {
        return Err(OtpError::TooMany);
    }
    body.position = end_place(data, body.favorite, &id, now_ms);
    data.items.push(StoredItem::new(id.clone(), body));
    Ok(id)
}

/// Gives a code these details, already cleaned.
fn put_details(data: &mut VaultData, id: &str, details: &OtpDetails, now_ms: i64) -> Result<(), OtpError> {
    let body = &data.item(id)?.body;
    let group_id = match &details.group_id {
        Some(group_id) => data.group(group_id).ok().map(|group| group.id.clone()),
        // The app does not see a group that is not here (yet), so it cannot mean to take the code out of it.
        None => body.group_id.clone().filter(|group_id| data.group(group_id).is_err()),
    };
    let position = if body.favorite == details.favorite {
        None
    } else {
        Some(end_place(data, details.favorite, id, now_ms))
    };

    let item = data.item_mut(id)?;
    let before = item.body.clone();
    item.set_text(OtpTextField::Service, &details.service, now_ms);
    item.set_text(OtpTextField::Account, &details.account, now_ms);
    item.set_text(OtpTextField::Note, &details.note, now_ms);
    item.body.group_id = group_id;
    item.body.favorite = details.favorite;
    if let Some(position) = position {
        item.body.position = position;
    }
    if item.body != before {
        item.edited(now_ms);
    }
    Ok(())
}

// ---- Places in a list ----

/// The records of a list in their order: id and position.
type Order = Vec<(String, String)>;

/// One part of the list, the codes in the Trash included: they keep their place for when they come back.
fn part(data: &VaultData, favorite: bool) -> Order {
    let mut order: Order = data
        .items
        .iter()
        .filter(|item| item.body.favorite == favorite)
        .map(|item| (item.id.clone(), item.body.position.clone()))
        .collect();
    order.sort_by(|a, b| (&a.1, &a.0).cmp(&(&b.1, &b.0)));
    order
}

fn group_order(data: &VaultData) -> Order {
    data.listed_groups()
        .into_iter()
        .map(|group| (group.id.clone(), group.body.position.clone()))
        .collect()
}

/// The order without one record, and where that one stood.
fn without(mut order: Order, id: &str) -> (Order, Option<usize>) {
    let index = order.iter().position(|(other, _)| other == id);
    if let Some(index) = index {
        order.remove(index);
    }
    (order, index)
}

/// The position after the last code of a part.
fn end_place(data: &mut VaultData, favorite: bool, id: &str, now_ms: i64) -> String {
    if let Some(position) = data.end_position(favorite) {
        return position;
    }
    let (order, _) = without(part(data, favorite), id);
    place_item(data, &order, id, order.len(), now_ms)
}

/// The position for `id` at an index of `order`, which does not hold it. When there is no room between its neighbours
/// the others get new positions as well, except those that a newer version changed.
fn place_item(data: &mut VaultData, order: &[(String, String)], id: &str, index: usize, now_ms: i64) -> String {
    let (position, others) = positions(order, id, index);
    if !others.is_empty() {
        for item in data.items.iter_mut().filter(|item| !item.is_newer()) {
            if let Some(position) = others.get(&item.id).filter(|new| **new != item.body.position) {
                item.body.position.clone_from(position);
                item.edited(now_ms);
            }
        }
    }
    position
}

/// As `place_item`, for groups.
fn place_group(data: &mut VaultData, order: &[(String, String)], id: &str, index: usize, now_ms: i64) -> String {
    let (position, others) = positions(order, id, index);
    for group in data.groups.iter_mut().filter(|group| !group.is_newer()) {
        if let Some(position) = others.get(&group.id).filter(|new| **new != group.body.position) {
            group.body.position.clone_from(position);
            group.edited(now_ms);
        }
    }
    position
}

/// The position of `id`, and new ones for the others when that is needed.
fn positions(order: &[(String, String)], id: &str, index: usize) -> (String, BTreeMap<String, String>) {
    let index = index.min(order.len());
    let (before, after) = order.split_at(index);
    let left = before.last().map(|(_, position)| position.as_str());
    let right = after.first().map(|(_, position)| position.as_str());
    if let Some(position) = key_between(left, right) {
        return (position, BTreeMap::new());
    }
    let ids = before
        .iter()
        .map(|(other, _)| other.as_str())
        .chain([id])
        .chain(after.iter().map(|(other, _)| other.as_str()));
    let mut all: BTreeMap<String, String> = ids.map(str::to_owned).zip(keys(order.len() + 1)).collect();
    let position = all.remove(id).unwrap_or_default();
    (position, all)
}
