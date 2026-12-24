//! A version restore of a protected file: the head it makes must open for a client that reads the file
//! row, as a sync client does. A restore copies the old version's chunks, which stay bound to that version's own
//! id; only a sealed body (core's `Client::restore_version`) publishes that id as the head's commitment. A
//! bodyless restore, the call the web makes, would leave the replaced version's commitment on the file and a head
//! no reader can open, so a server running `BB_VERSION_METADATA=1` (production) must refuse it.

use super::*;

/// The current head as a sync client reads it: the FILE ROW's sealed name and the current object version.
async fn read_head(account: &LiveAccount, root: &tempfile::TempDir, file_id: &str) -> TestResult<Vec<u8>> {
    let entry = account.client.get_file(file_id).await?;
    let versions = account.client.file_versions(file_id).await?;
    let version = versions
        .versions
        .iter()
        .find(|version| version.version_number == versions.current_version)
        .ok_or("version listing omitted its current version")?;
    let plan = beebeeb_types::plan_chunks(entry.size_bytes, ChunkProfile::Mobile);
    let description = DownloadFile {
        file_id: file_id.to_owned(),
        name_encrypted: entry.name_encrypted.ok_or("the file row has no sealed name")?,
        size_bytes: entry.size_bytes,
        chunk_size_bytes: plan.chunk_size_bytes,
        chunk_count: version.chunk_count,
        object_version_id: version.id.clone(),
        shared_with_me: false,
    };
    let downloads = DownloadService::new(
        account.client.clone(),
        Arc::new(Mutex::new(Store::open_in_memory()?)),
        root.path().join(format!("cache-{}", version.version_number)),
        64 * 1024 * 1024,
        MemoryBudget::NATIVE,
    )?;
    let path = match downloads.open(&description, 1).await? {
        DownloadResult::Ready(path) => path,
        DownloadResult::HandOff { .. } => return Err("small live download unexpectedly required handoff".into()),
        DownloadResult::Saved => return Err("cache download returned the save-to result variant".into()),
    };
    Ok(tokio::fs::read(path).await?)
}

/// The id of the version numbered `number`.
async fn version_id(account: &LiveAccount, file_id: &str, number: i64) -> TestResult<String> {
    let versions = account.client.file_versions(file_id).await?;
    Ok(versions
        .versions
        .iter()
        .find(|version| i64::from(version.version_number) == number)
        .ok_or_else(|| format!("no version {number}"))?
        .id
        .clone())
}

#[tokio::test]
#[ignore = "requires BB_LIVE_API_URL and BB_LIVE_MAILPIT_URL"]
async fn a_restored_version_opens_and_a_bodyless_restore_is_refused() -> TestResult {
    let account = provision_account().await?;
    let root = tempfile::tempdir()?;
    let first = b"first version: the content a restore brings back".to_vec();
    let second = b"second version: the content the restore replaces, a little longer".to_vec();
    let file_id = drive_upload(&account, &root, &first, 64 * 1024 * 1024, false)
        .await
        .map_err(|e| format!("first upload: {e}"))?;
    drive_replacement_upload(&account, &root, &file_id, &second)
        .await
        .map_err(|e| format!("replacement upload: {e}"))?;
    let head = read_head(&account, &root, &file_id)
        .await
        .map_err(|e| format!("reading the replacement head: {e}"))?;
    assert_eq!(head, second, "the replacement is the head");
    let first_version = version_id(&account, &file_id, 1).await?;

    // Red-first proof only: a command that restarts the server with BB_VERSION_METADATA off here, as the Windows
    // test server ran before 2026-12-18, shows what the bodyless restore below does to a protected file there.
    if let Ok(command) = env::var("BB_LIVE_BEFORE_VERSION_RESTORE") {
        let status = std::process::Command::new("sh").arg("-c").arg(&command).status()?;
        if !status.success() {
            return Err(format!("BB_LIVE_BEFORE_VERSION_RESTORE failed: {status}").into());
        }
    }
    // The web's call: no body. A protected head must not change.
    let response = reqwest::Client::new()
        .post(format!(
            "{}/api/v1/files/{file_id}/versions/{first_version}/restore",
            account.api_url
        ))
        .bearer_auth(stored_session_token(&account)?)
        .header("X-Beebeeb-Client", "web")
        .header("X-Beebeeb-Client-Version", env!("CARGO_PKG_VERSION"))
        .send()
        .await?;
    let status = response.status().as_u16();
    let body = response.text().await?;
    if status == 200 {
        let head = read_head(&account, &root, &file_id).await;
        return Err(format!(
            "the server accepted a bodyless restore of a protected file (is BB_VERSION_METADATA on?); \
             the head it made reads as {:?}",
            head.map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        )
        .into());
    }
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("version_metadata_required"), "{body}");
    assert_eq!(
        read_head(&account, &root, &file_id).await?,
        second,
        "a refused restore changes nothing"
    );

    // Core's restore seals the restored version's own id as the head's commitment: the head opens.
    let store = Mutex::new(Store::open_in_memory()?);
    let restored = account
        .client
        .restore_version(&account.session, &store, &file_id, &first_version)
        .await?;
    assert!(restored.counter.is_some(), "a protected restore publishes a counter");
    assert_eq!(
        read_head(&account, &root, &file_id).await?,
        first,
        "the restored head opens as the first version"
    );
    Ok(())
}
