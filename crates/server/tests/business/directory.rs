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
    assert!(second["next_cursor"].is_null());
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
    for path in ["realms/search", "realms/resolve"] {
        let response = TestClient::post(format!(
            "https://directory.test/_arkret/find/directory/{path}"
        ))
        .raw_json("{")
        .send(&service)
        .await;
        checked_json(response, StatusCode::BAD_REQUEST).await?;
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
        search(&service, json!({"query": "  CAFé_100%", "limit": 1})).await,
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

#[tokio::test]
async fn literal_search_in_isolation() -> Result<()> {
    isolated(async |db, state, _url, _schema| {
        seed_realms(db).await?;
        literal_search(db, state).await
    })
    .await
}
