use diesel_async::AsyncConnection;

use super::*;

async fn append_fixture(
    db: &Db,
    kind: AuditEventKind,
    resource_kind: Option<DirectoryResourceKindDb>,
    resource_id: Option<&str>,
    actor_id: Option<&str>,
    detail: Value,
    identity: ActorIdentity<'_>,
) -> Result<()> {
    let mut conn = db.get().await?;
    conn.transaction::<_, anyhow::Error, _>(async move |conn| {
        audit::record_on_connection(
            conn,
            kind,
            resource_kind,
            resource_id,
            actor_id,
            detail,
            identity,
        )
        .await
    })
    .await
}

async fn audit_page_boundaries(db: &Db, state: &AppState) -> Result<()> {
    let service = server::admin_service(state.clone());
    let page = async |key: &str, value: &str, limit: i64| {
        checked_json(
            TestClient::get("https://directory.test/_flagon/admin/audit")
                .query("limit", limit)
                .query(key, value)
                .bearer_auth("local-test-operator")
                .send(&service)
                .await,
            StatusCode::OK,
        )
        .await
    };
    let ids = |v: &Value| {
        v["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["audit_id"].as_i64().unwrap())
            .collect::<Vec<_>>()
    };
    reset_audit_fixture(db, "TRUNCATE directory_audit RESTART IDENTITY").await?;
    sql(db,"INSERT INTO directory_audit(occurred_at,kind,audit_digest) SELECT '2026-01-01'::timestamptz + least(i,3)*interval '1 second','expiry_purged',decode(repeat('00',32),'hex') FROM generate_series(1,5) i").await?;
    let first = checked_json(
        TestClient::get("https://directory.test/_flagon/admin/audit?limit=2")
            .bearer_auth("local-test-operator")
            .send(&service)
            .await,
        StatusCode::OK,
    )
    .await?;
    assert_eq!(ids(&first), [5, 4]);
    sql(db,"INSERT INTO directory_audit(occurred_at,kind,audit_digest) VALUES('2026-01-01 00:00:03+00','expiry_purged',decode(repeat('00',32),'hex'))").await?;
    let second = page("before", first["next_before"].as_str().unwrap(), 2).await?;
    assert_eq!(ids(&second), [3, 2]);
    let end = page("before", second["next_before"].as_str().unwrap(), 2).await?;
    assert_eq!(ids(&end), [1]);
    assert_eq!(end.get("next_before"), Some(&Value::Null));
    assert_eq!(end["has_more"], false);
    let fresh = page("after", first["next_after"].as_str().unwrap(), 2).await?;
    assert_eq!(ids(&fresh), [6]);
    let mut newer = page("since", "2025-12-31T00:00:00Z", 2).await?;
    for pair in [[1, 2], [3, 4], [5, 6]] {
        assert_eq!(ids(&newer), pair);
        newer = page("after", newer["next_after"].as_str().unwrap(), 2).await?;
    }
    assert!(ids(&newer).is_empty());
    sql(db,"INSERT INTO directory_audit(occurred_at,kind,audit_digest) VALUES('2026-01-01 00:00:01+00','expiry_purged',decode(repeat('00',32),'hex')),('2025-12-01','expiry_purged',decode(repeat('00',32),'hex'))").await?;
    let reverse = page("before", "8@2026-01-01T00:00:01Z", 2).await?;
    assert_eq!(ids(&reverse), [6, 5]);
    let previous = page("before", reverse["next_before"].as_str().unwrap(), 5).await?;
    assert_eq!(ids(&previous), [4, 3, 2]);
    let filtered = page("after", newer["next_after"].as_str().unwrap(), 2).await?;
    assert_eq!(ids(&filtered), [7]);
    let rollback = page("after", fresh["next_after"].as_str().unwrap(), 2).await?;
    assert_eq!(ids(&rollback), [7, 8]);
    for query in ["before=bad", "after=0:0", "before=0:1&after=0:1"] {
        checked_json(
            TestClient::get(format!(
                "https://directory.test/_flagon/admin/audit?{query}"
            ))
            .bearer_auth("local-test-operator")
            .send(&service)
            .await,
            StatusCode::BAD_REQUEST,
        )
        .await?;
    }
    reset_audit_fixture(db, "TRUNCATE directory_audit RESTART IDENTITY").await?;
    Ok(())
}

async fn chain_batch_boundaries(db: &Db) -> Result<()> {
    let append = async || {
        append_fixture(
            db,
            AuditEventKind::ExpiryPurged,
            None,
            None,
            None,
            json!({"reason":"x".repeat(4096)}),
            ActorIdentity::default(),
        )
        .await
    };
    for _ in 0..127 {
        append().await?;
    }
    let valid = audit::verify_chain(db).await?;
    assert!(valid.ok);
    assert_eq!(valid.checked_rows, 127);
    for bad in [128, 129] {
        sql(db,"INSERT INTO directory_audit(kind,detail,prev_digest,audit_digest) VALUES('expiry_purged','{}',decode(repeat('00',32),'hex'),decode(repeat('01',32),'hex'))").await?;
        let broken = audit::verify_chain(db).await?;
        assert_eq!(broken.failure.unwrap().audit_id, bad);
        assert_eq!(broken.chain_rows, bad - 1);
        reset_audit_fixture(
            db,
            &format!("DELETE FROM directory_audit WHERE audit_id={bad}"),
        )
        .await?;
        sql(
            db,
            &format!("ALTER SEQUENCE directory_audit_audit_id_seq RESTART WITH {bad}"),
        )
        .await?;
        append().await?;
    }
    for _ in 0..129 {
        append().await?;
    }
    let (verified, added) = tokio::join!(audit::verify_chain(db), append());
    added?;
    let verified = verified?;
    assert!(verified.ok && [258, 259].contains(&verified.checked_rows));
    assert_eq!(verified.last_audit_id, Some(verified.checked_rows));
    let complete = audit::verify_chain(db).await?;
    assert!(complete.ok);
    assert_eq!(complete.chain_rows, 259);
    reset_audit_fixture(db, "TRUNCATE directory_audit RESTART IDENTITY").await?;
    Ok(())
}

async fn operator_audit(db: &Db, state: &AppState) -> Result<()> {
    let service = server::admin_service(state.clone());
    let empty = audit::verify_chain(db).await?;
    assert!(empty.ok);
    assert_eq!(empty.checked_rows, 0);
    append_fixture(
        db,
        AuditEventKind::AdminResourceUpserted,
        None,
        None,
        None,
        json!({"reason":"historical"}),
        ActorIdentity::default(),
    )
    .await?;
    append_fixture(
        db,
        AuditEventKind::AdminResourceDeleted,
        Some(DirectoryResourceKindDb::Realm),
        Some(&realm(2)),
        Some("ak:did_core:web:operator.test"),
        json!({"reason":"operator decision"}),
        ActorIdentity {
            authentication_method: Some("rotating_hmac"),
            authenticated_credential_id: Some("admin:key-a"),
            asserted_operator_localpart: Some("unverified-byline"),
        },
    )
    .await?;
    let valid = audit::verify_chain(db).await?;
    assert!(valid.ok);
    assert_eq!(valid.chain_rows, 2);
    assert_eq!(valid.head_digest.as_ref().unwrap().len(), 64);
    assert!(
        append_fixture(
            db,
            AuditEventKind::ExpiryPurged,
            None,
            None,
            Some("not-a-principal"),
            json!({}),
            ActorIdentity::default(),
        )
        .await
        .is_err()
    );
    for path in ["audit", "audit/verify"] {
        checked_json(
            TestClient::get(format!("https://directory.test/_flagon/admin/{path}"))
                .send(&service)
                .await,
            StatusCode::UNAUTHORIZED,
        )
        .await?;
        checked_json(
            TestClient::get(format!("https://directory.test/_flagon/admin/{path}"))
                .bearer_auth("wrong")
                .send(&service)
                .await,
            StatusCode::UNAUTHORIZED,
        )
        .await?;
    }
    let feed = checked_json(
        TestClient::get("https://directory.test/_flagon/admin/audit?limit=1")
            .bearer_auth("local-test-operator")
            .send(&service)
            .await,
        StatusCode::OK,
    )
    .await?;
    assert_eq!(feed["events"].as_array().unwrap().len(), 1);
    assert_eq!(
        feed["events"][0]["authenticated_credential_id"],
        "admin:key-a"
    );
    assert_eq!(
        feed["events"][0]["asserted_operator_localpart"],
        "unverified-byline"
    );
    checked_json(
        TestClient::get("https://directory.test/_flagon/admin/audit?since=invalid")
            .bearer_auth("local-test-operator")
            .send(&service)
            .await,
        StatusCode::BAD_REQUEST,
    )
    .await?;
    let future = TestClient::get("https://directory.test/_flagon/admin/audit")
        .query("since", "2099-01-01T00:00:00Z")
        .bearer_auth("local-test-operator")
        .send(&service)
        .await;
    assert!(
        checked_json(future, StatusCode::OK).await?["events"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        checked_json(
            TestClient::get("https://directory.test/_flagon/admin/audit/verify")
                .bearer_auth("local-test-operator")
                .send(&service)
                .await,
            StatusCode::OK
        )
        .await?["ok"],
        true
    );
    // Production append-only protection must reject modifying even a valid chain.
    assert!(
        sql(db, "UPDATE directory_audit SET detail='{}'")
            .await
            .is_err()
    );
    // A forged append cannot be mistaken for a valid historical chain.
    sql(db, "INSERT INTO directory_audit(kind,detail,prev_digest,audit_digest) VALUES('expiry_purged','{}',decode(repeat('00',32),'hex'),decode(repeat('01',32),'hex'))").await?;
    let broken = audit::verify_chain(db).await?;
    assert!(!broken.ok);
    assert_eq!(
        broken.failure.unwrap().reason,
        "prev_digest does not match previous audit_digest"
    );
    for has_valid_row in [false, true] {
        reset_audit_fixture(db, "TRUNCATE directory_audit RESTART IDENTITY").await?;
        if has_valid_row {
            append_fixture(
                db,
                AuditEventKind::ExpiryPurged,
                None,
                None,
                None,
                json!({}),
                ActorIdentity::default(),
            )
            .await?;
        }
        let before = audit::verify_chain(db).await?;
        assert!(before.ok);
        assert_eq!(before.checked_rows, if has_valid_row { 1 } else { 0 });
        assert_eq!(before.chain_rows, before.checked_rows);
        for statement in [
            "INSERT INTO directory_audit(kind,detail) VALUES('admin_resource_upserted','{}')",
            "INSERT INTO directory_audit(kind,detail,audit_digest) VALUES('expiry_purged','{}',NULL)",
        ] {
            let error = sql(db, statement).await.unwrap_err();
            let Some(diesel::result::Error::DatabaseError(kind, info)) =
                error.downcast_ref::<diesel::result::Error>()
            else {
                panic!("missing audit digest failed outside the SQL constraint: {error:#}");
            };
            assert_eq!(*kind, diesel::result::DatabaseErrorKind::NotNullViolation);
            assert_eq!(info.column_name(), Some("audit_digest"));
            assert_eq!(
                serde_json::to_value(audit::verify_chain(db).await?)?,
                serde_json::to_value(&before)?,
                "rejected unchained row must leave the entire verified chain unchanged"
            );
        }
    }
    reset_audit_fixture(db, "TRUNCATE directory_audit RESTART IDENTITY").await?;
    sql(db, "INSERT INTO directory_audit(kind,detail,prev_digest,audit_digest) VALUES('expiry_purged','{}',decode(repeat('00',32),'hex'),decode(repeat('01',32),'hex'))").await?;
    assert_eq!(
        audit::verify_chain(db).await?.failure.unwrap().reason,
        "first chained row has non-null prev_digest"
    );
    reset_audit_fixture(db, "TRUNCATE directory_audit RESTART IDENTITY").await?;
    sql(db, "INSERT INTO directory_audit(kind,detail,audit_digest) VALUES('expiry_purged','{}',decode(repeat('01',32),'hex'))").await?;
    assert_eq!(
        audit::verify_chain(db).await?.failure.unwrap().reason,
        "audit_digest does not match recomputed digest"
    );
    reset_audit_fixture(db, "TRUNCATE directory_audit RESTART IDENTITY").await?;
    Ok(())
}

#[tokio::test]
async fn audit_page_boundaries_in_isolation() -> Result<()> {
    isolated(async |db, state, _url, _schema| audit_page_boundaries(db, state).await).await
}

#[tokio::test]
async fn operator_audit_in_isolation() -> Result<()> {
    isolated(async |db, state, _url, _schema| operator_audit(db, state).await).await
}

#[tokio::test]
async fn chain_batch_boundaries_in_isolation() -> Result<()> {
    isolated(async |db, _state, _url, _schema| chain_batch_boundaries(db).await).await
}
