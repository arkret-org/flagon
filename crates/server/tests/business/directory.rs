use super::*;

pub(super) async fn seed_realms(db: &Db) -> Result<()> {
    for (index, name, expired) in [
        (2, "Alpha public", false),
        (3, "Beta public", false),
        (4, "Expired public", true),
    ] {
        let timestamp = if expired {
            "now() - interval '1 day'"
        } else {
            "now() + interval '1 day'"
        };
        sql(db, &format!("INSERT INTO directory_public_realm_entries (realm_id, public_metadata, indexed_at, expires_at, confirmed_public_at) VALUES ('{}', '{{\"display_name\":\"{name}\",\"summary\":\"Discovery hint only\"}}', now() - interval '2 days', {timestamp}, now() - interval '2 days')", realm(index))).await?;
    }
    Ok(())
}

async fn public_index(db: &Db, state: &AppState) -> Result<()> {
    seed_realms(db).await?;
    let service = server::service(state.clone());
    let page = checked_json(
        search(&service, json!({"query": "public", "limit": 1})).await,
        StatusCode::OK,
    )
    .await?;
    assert_eq!(page["realms"].as_array().unwrap().len(), 1);
    assert_eq!(page["has_more"], true);
    let cursor = page["next_cursor"].as_str().unwrap();
    let second = checked_json(
        search(
            &server::service(AppState::new(state.config().clone(), db.clone())?),
            json!({"query": "public", "limit": 1, "cursor": cursor}),
        )
        .await,
        StatusCode::OK,
    )
    .await?;
    assert_eq!(second["has_more"], false);
    assert_ne!(
        page["realms"][0]["realm_id"],
        second["realms"][0]["realm_id"]
    );
    assert!(second.get("next_cursor").is_none());
    assert_eq!(
        checked_json(
            search(&service, json!({"query":"Alpha"})).await,
            StatusCode::OK
        )
        .await?["realms"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let maximum = checked_json(
        search(&service, json!({"query": "public", "limit": 100})).await,
        StatusCode::OK,
    )
    .await?;
    assert_eq!(maximum["realms"].as_array().unwrap().len(), 2);
    assert_eq!(maximum["has_more"], false);
    let resolved = checked_json(resolve(&service, &realm(2)).await, StatusCode::OK).await?;
    assert_eq!(resolved["public_metadata"]["display_name"], "Alpha public");
    assert_eq!(resolved.as_object().unwrap().len(), 4);
    for id in [realm(4), realm(5)] {
        checked_json(resolve(&service, &id).await, StatusCode::NOT_FOUND).await?;
    }
    for invalid in [
        json!({"query": "public", "limit": 0}),
        json!({"query": ""}),
        json!({"query": "public", "limit": 101}),
        json!({"query": "x".repeat(129)}),
    ] {
        checked_json(
            search(&service, invalid).await,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await?;
    }
    checked_json(
        search(
            &service,
            json!({"query": "public", "limit": 2, "cursor": cursor}),
        )
        .await,
        StatusCode::BAD_REQUEST,
    )
    .await?;
    let malformed = checked_json(
        search(&service, json!({"query": "public", "cursor": "tampered"})).await,
        StatusCode::BAD_REQUEST,
    )
    .await?;
    let problem: arkret_wire::Problem = serde_json::from_value(malformed.clone())?;
    assert_eq!(
        problem.error_code(),
        Some(arkret_wire::ErrorCode::InvalidRequest)
    );
    assert_eq!(problem.diagnostic_code(), "cursor_invalid");
    for action in ["search", "resolve"] {
        let response = Signed::raw(action, "{".into(), jiff::Timestamp::now().as_second())
            .request()
            .send(&service)
            .await;
        let problem: arkret_wire::Problem =
            serde_json::from_value(checked_json(response, StatusCode::UNAUTHORIZED).await?)?;
        assert_eq!(problem.diagnostic_code(), "http_signature_invalid");
    }
    Ok(())
}

async fn literal_search(db: &Db, state: &AppState) -> Result<()> {
    let service = server::service(state.clone());
    for (index, name) in [
        (7, "Café_100% 科研社区"),
        (8, "CaféX1000 科研社区"),
        (9, r"CAFé_100%! \ 频道"),
        (10, "Research!_group"),
        (11, "ΟΣ"),
    ] {
        diesel::sql_query(
            "INSERT INTO directory_public_realm_entries
             (realm_id, public_metadata, indexed_at, expires_at, confirmed_public_at)
             VALUES ($1, $2, now(), now()+interval '1 day', now())",
        )
        .bind::<diesel::sql_types::Text, _>(realm(index))
        .bind::<diesel::sql_types::Jsonb, _>(json!({"display_name": name}))
        .execute(&mut *db.get().await?)
        .await?;
    }
    let blank = checked_json(
        search(&service, json!({"query": "   "})).await,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await?;
    assert_eq!(
        serde_json::from_value::<arkret_wire::Problem>(blank)?.code(),
        "schema_violation"
    );
    for (query, ids) in [
        ("%", vec![7, 9]),
        ("_", vec![7, 9, 10]),
        ("!_", vec![10]),
        (r"\", vec![9]),
        ("科研社区", vec![7, 8]),
        ("研社", vec![7, 8]),
        ("频", vec![9]),
        ("ΟΣ", vec![11]),
        ("  CAFé_100%  ", vec![7, 9]),
        ("a", vec![2, 3, 7, 8, 9, 10]),
        ("public", vec![2, 3]),
        ("_missing%", vec![]),
        ("\0", vec![]),
    ] {
        let body = checked_json(
            search(&service, json!({"query": query})).await,
            StatusCode::OK,
        )
        .await?;
        let mut found = body["realms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["realm_id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let mut expected = ids.into_iter().map(realm).collect::<Vec<_>>();
        found.sort();
        expected.sort();
        assert_eq!(found, expected, "query {query:?}");
        assert_eq!(body["has_more"], false);
    }
    let first = checked_json(
        search(&service, json!({"query": "  CAFÉ_100%", "limit": 1})).await,
        StatusCode::OK,
    )
    .await?;
    let cursor = first["next_cursor"].as_str().unwrap();
    let next = checked_json(
        search(
            &service,
            json!({"query": "café_100% ", "limit": 1, "cursor": cursor}),
        )
        .await,
        StatusCode::OK,
    )
    .await?;
    let mut page_ids = [
        first["realms"][0]["realm_id"].as_str().unwrap(),
        next["realms"][0]["realm_id"].as_str().unwrap(),
    ];
    page_ids.sort();
    assert_eq!(page_ids, [realm(7), realm(9)]);
    assert_eq!(next["has_more"], false);
    checked_json(
        search(
            &service,
            json!({"query": "café_100", "limit": 1, "cursor": cursor}),
        )
        .await,
        StatusCode::BAD_REQUEST,
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn public_index_in_isolation() -> Result<()> {
    isolated(async |db, state, _url, _schema| public_index(db, state).await).await
}

async fn rejection(response: Response, status: StatusCode, selector: &str) -> Result<()> {
    let problem: arkret_wire::Problem =
        serde_json::from_value(checked_json(response, status).await?)?;
    assert_eq!(problem.diagnostic_code(), selector);
    Ok(())
}

#[tokio::test]
async fn authenticate_before_parsing_and_claim_once_across_replicas() -> Result<()> {
    isolated(async |db, state, _url, _schema| {
        let service = server::service(state.clone());
        let replica = server::service(AppState::new(state.config().clone(), db.clone())?);
        let unauthorized = StatusCode::UNAUTHORIZED;
        let unsigned = || {
            TestClient::post("https://directory.test/_arkret/find/directory/realms/search")
                .raw_json("{")
        };
        rejection(
            unsigned().send(&service).await,
            unauthorized,
            "http_signature_required",
        )
        .await?;
        rejection(
            unsigned()
                .add_header("content-encoding", "identity", true)
                .send(&service)
                .await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_content_encoding",
        )
        .await?;
        rejection(
            unsigned()
                .add_header("content-length", "8388609", true)
                .send(&service)
                .await,
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
        )
        .await?;
        for path in ["_arkret/describe", "_arkret/find/directory/describe"] {
            rejection(
                TestClient::get(format!("https://directory.test/{path}"))
                    .add_header("Source-Service-ID", "ak:did_core:web:reader.test", true)
                    .send(&service)
                    .await,
                unauthorized,
                "unauthenticated",
            )
            .await?;
        }
        let signed = Signed::new("search", json!({"query":"public"}));
        for header in [
            "X-Arkret-Unknown",
            "Arkret-Unknown",
            "Authorization",
            "DPoP",
            "Arkret-Managed-Device",
        ] {
            rejection(
                signed
                    .request()
                    .add_header(header, "unregistered", true)
                    .send(&service)
                    .await,
                unauthorized,
                "unauthenticated",
            )
            .await?;
        }
        let expired = Signed::raw(
            "search",
            r#"{"query":"public"}"#.into(),
            jiff::Timestamp::now().as_second() - 60,
        );
        rejection(
            expired.request().send(&service).await,
            unauthorized,
            "signature_window_invalid",
        )
        .await?;
        let mut untrusted = state.config().clone();
        untrusted.reader_keys = Default::default();
        let untrusted = server::service(AppState::new(untrusted, db.clone())?);
        rejection(
            signed.request().send(&untrusted).await,
            unauthorized,
            "http_signature_invalid",
        )
        .await?;
        let tampered = r#"{"query":"tampered"}"#;
        use arkret_signatures::http_signature::{ContentDigest, ContentDigestAlgorithm};
        let digest = ContentDigest::compute(tampered.as_bytes(), ContentDigestAlgorithm::Sha256);
        for request in [
            signed.request().raw_json(tampered),
            signed.request().raw_json(tampered).add_header(
                "content-digest",
                digest.wire_value,
                true,
            ),
            signed
                .request()
                .add_header("Source-Service-ID", "ak:did_core:web:other.test", false),
            signed.request().add_header(
                "destination-service-id",
                "ak:did_core:web:other.test",
                true,
            ),
            signed
                .request()
                .add_header("idempotency-key", "uncovered", true),
            signed
                .request()
                .add_header("source-trust-domain", "ak:trust_domain:other.test", true),
        ] {
            rejection(
                request.send(&service).await,
                unauthorized,
                "http_signature_invalid",
            )
            .await?;
        }
        // None of the admission failures consumed this delivery nonce.
        checked_json(signed.request().send(&service).await, StatusCode::OK).await?;
        rejection(
            signed.request().send(&replica).await,
            unauthorized,
            "http_signature_invalid",
        )
        .await?;
        checked_json(
            search(&replica, json!({"query":"public"})).await,
            StatusCode::OK,
        )
        .await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn literal_search_in_isolation() -> Result<()> {
    isolated(async |db, state, _url, _schema| {
        seed_realms(db).await?;
        literal_search(db, state).await
    })
    .await
}

async fn check_frozen_search(db: &Db, state: &AppState, url: &str) -> Result<()> {
    let service = server::service(state.clone());
    let replica = server::service(AppState::new(config(url), Db::connect(url)?)?);
    let add = async |i| {
        sql(db, &format!(
            "INSERT INTO directory_public_realm_entries(realm_id,public_metadata,indexed_at,expires_at,confirmed_public_at)
             VALUES('{}',jsonb_build_object('display_name','public'),now()-interval '1 day',now()+interval '1 day',now()-interval '1 day')", realm(i))).await
    };
    for i in [1, 3, 4, 5, 6, 7, 8] {
        add(i).await?;
    }
    let page = checked_json(
        search(&service, json!({"query":"public","limit":1})).await,
        StatusCode::OK,
    )
    .await?;
    assert_eq!(page["realms"][0]["realm_id"], realm(1));
    let token = page["next_cursor"].as_str().unwrap();
    let body = json!({"query":"public","limit":1,"cursor":token});
    let raw = arkret_canonical::canonical::canonical_json_string(&body)?;
    rejection(
        TestClient::post("https://directory.test/_arkret/find/directory/realms/search")
            .raw_json(raw.clone())
            .send(&replica)
            .await,
        StatusCode::UNAUTHORIZED,
        "http_signature_required",
    )
    .await?;
    rejection(
        Signed::from_reader(
            "search",
            raw,
            jiff::Timestamp::now().as_second(),
            "did:web:second.test#directory",
            &[63; 32],
        )
        .request()
        .send(&replica)
        .await,
        StatusCode::BAD_REQUEST,
        "cursor_integrity_invalid",
    )
    .await?;
    add(2).await?;
    sql(db,&format!("UPDATE directory_public_realm_entries SET public_metadata=jsonb_build_object('display_name','renamed public') WHERE realm_id='{}'",realm(3))).await?;
    server::index_maintenance::execute(
        db,
        server::index_maintenance::MaintenanceCommand::Remove {
            realm_id: arkret_wire::RealmId::new(realm(4))?,
            reason: "withdrawn".into(),
        },
    )
    .await?;
    sql(db,&format!("UPDATE directory_public_realm_entries SET expires_at=now()-interval '1 second' WHERE realm_id='{}'",realm(5))).await?;
    sql(db,&format!("UPDATE directory_public_realm_entries SET public_metadata=public_metadata WHERE realm_id='{}'",realm(6))).await?;
    let first = arkret_server::CursorAuthority::decode_stream(token)?;
    tokio::time::sleep(Duration::from_millis(8)).await;
    for host in [&replica, &service] {
        let second = checked_json(search(host, body.clone()).await, StatusCode::OK).await?;
        assert_eq!(second["realms"][0]["realm_id"], realm(6));
        let next = second["next_cursor"].as_str().unwrap();
        let decoded = arkret_server::CursorAuthority::decode_stream(next)?;
        assert_eq!(decoded.expires_at, first.expires_at);
        assert!(decoded.issued_at > first.issued_at);
        let third = checked_json(
            search(&service, json!({"query":"public","limit":1,"cursor":next})).await,
            StatusCode::OK,
        )
        .await?;
        assert_eq!(third["realms"][0]["realm_id"], realm(7));
    }
    let current = checked_json(
        search(&replica, json!({"query":"public"})).await,
        StatusCode::OK,
    )
    .await?;
    assert_eq!(current["realms"][1]["realm_id"], realm(2));
    assert_eq!(
        current["realms"][2]["public_metadata"]["display_name"],
        "renamed public"
    );
    let mut expired = first;
    expired.issued_at -= jiff::SignedDuration::from_secs(301);
    expired.expires_at -= jiff::SignedDuration::from_secs(301);
    rejection(
        search(
            &service,
            json!({"query":"public","limit":1,"cursor":expired.encode()?}),
        )
        .await,
        StatusCode::CONFLICT,
        "cursor_expired",
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn frozen_search_excludes_new_and_changed_entries_across_replicas() -> Result<()> {
    isolated(async |db, state, url, _| check_frozen_search(db, state, url).await).await
}

async fn check_capacity(db: &Db, state: &AppState) -> Result<()> {
    seed_realms(db).await?;
    let service = server::service(state.clone());
    let page = checked_json(
        search(&service, json!({"query":"public","limit":1})).await,
        StatusCode::OK,
    )
    .await?;
    let next_page = json!({"query":"public","limit":1,"cursor":page["next_cursor"]});
    let original =
        arkret_server::CursorAuthority::decode_stream(page["next_cursor"].as_str().unwrap())?;
    for corrupt in ["expires_ms=0", "reader='other'"] {
        sql(db, &format!("UPDATE directory_cursors SET {corrupt}")).await?;
        rejection(
            search(&service, next_page.clone()).await,
            StatusCode::BAD_REQUEST,
            "cursor_integrity_invalid",
        )
        .await?;
        sql(
            db,
            &format!(
                "UPDATE directory_cursors SET reader='ak:did_core:web:reader.test', expires_ms={}",
                original.expires_at.as_millisecond()
            ),
        )
        .await?;
    }
    sql(db,"INSERT INTO directory_cursors SELECT i::text, (extract(epoch FROM now())*1000)::bigint+45000,
            'ak:did_core:web:reader.test','{}'::jsonb FROM generate_series(1,2047) i").await?;
    let full = search(&service, json!({"query":"public","limit":1})).await;
    let wait = full.headers()["retry-after"].to_str()?.parse::<u64>()?;
    assert!((40..=45).contains(&wait));
    checked_json(full, StatusCode::SERVICE_UNAVAILABLE).await?;
    checked_json(
        search(
            &service,
            json!({"query":"public","limit":1,"cursor":page["next_cursor"]}),
        )
        .await,
        StatusCode::OK,
    )
    .await?;
    sql(db,"UPDATE directory_cursors SET reader='other' WHERE reader='ak:did_core:web:reader.test' AND binding='{}'").await?;
    sql(db,"INSERT INTO directory_cursors SELECT i::text, (extract(epoch FROM now())*1000)::bigint+25000,
            'other','{}'::jsonb FROM generate_series(2048,16383) i").await?;
    let full = search(&service, json!({"query":"public","limit":1})).await;
    assert!((20..=25).contains(&full.headers()["retry-after"].to_str()?.parse::<u64>()?));
    checked_json(full, StatusCode::SERVICE_UNAVAILABLE).await?;
    let metrics = TestClient::get("https://local/metrics")
        .send(&server::metrics_service(state.clone()))
        .await
        .take_string()
        .await?;
    assert!(metrics.contains("flagon_active_cursors 16384"));
    assert!(metrics.contains("flagon_rejections_total{reason=\"cursor_capacity\"} 2"));
    assert!(metrics.contains("flagon_http_responses_total{status=\"503\"} 2"));
    Ok(())
}

#[tokio::test]
async fn capacity_uses_earliest_expiry_and_preserves_live_handles() -> Result<()> {
    isolated(async |db, state, _, _| check_capacity(db, state).await).await
}

#[tokio::test]
async fn withdrawal_during_issuance_rechecks_the_page_and_lookahead() -> Result<()> {
    use diesel_async::AsyncConnection;
    isolated(async |db, state, _, _| {
        seed_realms(db).await?;
        let service = server::service(state.clone());
        let mut writer = db.get().await?;
        for (withdrawn, survivor) in [(3, 2), (2, 3)] {
            let ready = tokio::sync::Notify::new();
            let change = writer.transaction::<_, anyhow::Error, _>(async |conn| {
                diesel::sql_query("SELECT pg_advisory_xact_lock(hashtextextended(current_schema()::text || '.directory_cursors', 0))")
                    .execute(conn).await?;
                ready.notify_one();
                // Wait for this page to finish reading the two candidates before
                // withdrawing one. Observe our own lock rather than sleeping.
                diesel::sql_query(
                    "DO $$ BEGIN
                        FOR attempt IN 1..300 LOOP
                            EXIT WHEN EXISTS (
                                SELECT FROM pg_locks held JOIN pg_locks waiter
                                USING (locktype, database, classid, objid, objsubid)
                                WHERE held.pid=pg_backend_pid() AND held.locktype='advisory'
                                  AND held.granted AND NOT waiter.granted
                            );
                            IF attempt=300 THEN RAISE EXCEPTION 'cursor issuer never queued'; END IF;
                            PERFORM pg_sleep(0.01);
                        END LOOP;
                    END $$",
                ).execute(conn).await?;
                diesel::sql_query("UPDATE directory_public_realm_entries SET confirmed_public_at=NULL,
                    public_metadata=NULL, removed_at=now() WHERE realm_id=$1")
                    .bind::<diesel::sql_types::Text,_>(realm(withdrawn))
                    .execute(conn).await?;
                Ok(())
            });
            let ((), response) = tokio::try_join!(change, async {
                ready.notified().await;
                Ok(search(&service, json!({"query":"public","limit":1})).await)
            })?;
            let page = checked_json(response, StatusCode::OK).await?;
            assert_eq!(page["realms"][0]["realm_id"], realm(survivor));
            assert_eq!(page["has_more"], false);
            assert!(page.get("next_cursor").is_none());
            sql(db,"DO $$ BEGIN IF EXISTS (SELECT FROM directory_cursors) THEN RAISE EXCEPTION 'unexpected cursor'; END IF; END $$").await?;
            sql(db,"DELETE FROM directory_public_realm_entries").await?;
            seed_realms(db).await?;
        }
        Ok(())
    }).await
}

#[tokio::test]
async fn replicas_competing_for_the_last_cursor_share_one_capacity_decision() -> Result<()> {
    isolated(async |db, state, url, _| {
        seed_realms(db).await?;
        sql(db, "INSERT INTO directory_cursors
                 SELECT i::text, (extract(epoch FROM now())*1000)::bigint + 45000, 'reader-'||i, '{}'::jsonb
                 FROM generate_series(1,16383) i").await?;
        let first = server::service(state.clone());
        let second = server::service(AppState::new(config(url), Db::connect(url)?)?);
        let body = json!({"query":"public", "limit":1});
        let (a,b) = tokio::join!(search(&first, body.clone()), search(&second, body));
        let (ok, full) = if a.status_code == Some(StatusCode::SERVICE_UNAVAILABLE) { (b,a) } else { (a,b) };
        assert!(checked_json(ok, StatusCode::OK).await?["next_cursor"].is_string());
        let wait = full.headers()["retry-after"].to_str()?.parse::<u64>()?;
        assert!((35..=45).contains(&wait));
        checked_json(full, StatusCode::SERVICE_UNAVAILABLE).await?;
        sql(db, "DO $$ BEGIN IF (SELECT count(*) FROM directory_cursors) <> 16384
             THEN RAISE EXCEPTION 'cursor capacity changed'; END IF; END $$").await?;
        Ok(())
    }).await
}

#[tokio::test]
async fn each_public_request_prunes_at_most_one_batch_of_expired_buckets() -> Result<()> {
    isolated(async |db, state, _, _| {
        seed_realms(db).await?;
        for (ip_max, resource_max, invalid) in [(8,8,false), (0,8,false), (8,0,false), (0,0,false), (8,8,true)] {
            sql(db,"DELETE FROM directory_query_limits").await?;
            sql(db,"INSERT INTO directory_query_limits SELECT sha256(convert_to(i::text,'UTF8')), now() - interval '1 minute', 1 FROM generate_series(1,96) i").await?;
            let mut config = state.config().clone();
            config.query_max_queries_per_ip_per_min = ip_max;
            config.query_max_resolves_per_resource_per_min = resource_max;
            let service = server::service(AppState::new(config,db.clone())?);
            if invalid {
                let expired = Signed::raw("search", r#"{"query":"public"}"#.to_owned(), 1);
                checked_json(expired.request().send(&service).await, StatusCode::UNAUTHORIZED).await?;
            } else {
                checked_json(search(&service, json!({"query":"public"})).await, StatusCode::OK).await?;
            }
            sql(db, "DO $$ BEGIN IF (SELECT count(*) FROM directory_query_limits WHERE until_at <= now()) <> 64
                 THEN RAISE EXCEPTION 'expected one cleanup'; END IF; END $$").await?;
            for _ in 0..2 {
                checked_json(search(&service, json!({"query":"public"})).await, StatusCode::OK).await?;
            }
            sql(db, "DO $$ BEGIN IF EXISTS (SELECT FROM directory_query_limits WHERE until_at <= now())
                 THEN RAISE EXCEPTION 'expired buckets did not drain'; END IF; END $$").await?;
        }
        Ok(())
    }).await
}

#[tokio::test]
async fn public_admission_fails_closed_when_rate_buckets_are_unavailable() -> Result<()> {
    isolated(async |db, state, _, _| {
        seed_realms(db).await?;
        sql(
            db,
            "ALTER TABLE directory_query_limits RENAME TO unavailable_limits",
        )
        .await?;
        for ip_max in [0, 8] {
            let mut config = state.config().clone();
            config.query_max_queries_per_ip_per_min = ip_max;
            let service = server::service(AppState::new(config, db.clone())?);
            let rejected = search(&service, json!({"query":"public"})).await;
            assert_eq!(rejected.headers()["retry-after"], "1");
            checked_json(rejected, StatusCode::SERVICE_UNAVAILABLE).await?;
        }
        Ok(())
    })
    .await
}
