use super::*;

fn confirmation(index: u8, name: &str) -> Value {
    let now = arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .unwrap();
    json!({"realm_id":realm(index),"public_metadata":{"display_name":name,"summary":"Non-authoritative public hint"},"discoverability":"public",
        "confirmed_at":(now-jiff::SignedDuration::from_secs(2)).utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        "expires_at":(now+jiff::SignedDuration::from_hours(1)).utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),"reason":"operator checked current public state"})
}

fn index_cli(url: &str, args: &[&str]) -> Result<std::process::Output> {
    Ok(
        std::process::Command::new(env!("CARGO_BIN_EXE_flagon-index"))
            .env("DATABASE_URL", url)
            .args(args)
            .output()?,
    )
}

fn load_cli(url: &str, input: &Value, confirm: bool) -> Result<std::process::Output> {
    let path = std::env::temp_dir().join(format!(
        "flagon-confirm-{}-{}.json",
        std::process::id(),
        arkret_canonical::Timestamp::now().as_nanosecond()
    ));
    std::fs::write(&path, serde_json::to_vec(input)?)?;
    let args = if confirm {
        vec!["load", path.to_str().unwrap(), "--confirm-public"]
    } else {
        vec!["load", path.to_str().unwrap()]
    };
    let result = index_cli(url, &args);
    std::fs::remove_file(path)?;
    result
}

fn cli_json(output: std::process::Output) -> Result<Value> {
    anyhow::ensure!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[allow(
    clippy::redundant_field_names,
    reason = "Diesel QueryableByName generated initializers"
)]
mod maintenance_rows {
    #[derive(diesel::QueryableByName)]
    pub(super) struct Count {
        #[diesel(sql_type=diesel::sql_types::BigInt)]
        pub count: i64,
    }
    #[derive(diesel::QueryableByName)]
    pub(super) struct Identity {
        #[diesel(sql_type=diesel::sql_types::Nullable<diesel::sql_types::Text>)]
        pub actor_id: Option<String>,
        #[diesel(sql_type=diesel::sql_types::Text)]
        pub authentication_method: String,
        #[diesel(sql_type=diesel::sql_types::Jsonb)]
        pub detail: Value,
    }
    use serde_json::Value;
}

async fn index_count(db: &Db, id: &str) -> Result<i64> {
    let row = diesel::sql_query(
        "SELECT count(*)::bigint AS count FROM directory_public_realm_entries WHERE realm_id=$1",
    )
    .bind::<diesel::sql_types::Text, _>(id)
    .get_result::<maintenance_rows::Count>(&mut *db.get().await?)
    .await?;
    Ok(row.count)
}

async fn not_found_body(response: Response) -> Result<Value> {
    let mut value = checked_json(response, StatusCode::NOT_FOUND).await?;
    // Instance is a fresh per-request identifier, not a discoverability difference.
    assert!(
        value["instance"]
            .as_str()
            .unwrap()
            .starts_with("ak:request:")
    );
    value["instance"] = json!("request-specific");
    Ok(value)
}

async fn private_index_maintenance(
    db: &Db,
    state: &AppState,
    url: &str,
    schema: &str,
) -> Result<()> {
    let service = server::service(state.clone());
    assert!(index_cli(url, &["migrate"])?.status.success());
    let first = confirmation(20, "Manual public first");
    assert!(!load_cli(url, &first, false)?.status.success());
    assert_eq!(index_count(db, &realm(20)).await?, 0);
    let loaded = cli_json(load_cli(url, &first, true)?)?;
    let entry: arkret_models_discovery::PublicRealmDirectoryEntry =
        serde_json::from_value(loaded.clone())?;
    entry.validate()?;
    assert_eq!(
        checked_json(resolve(&service, &realm(20)).await, StatusCode::OK).await?,
        loaded
    );
    assert_eq!(loaded.as_object().unwrap().len(), 4);
    let reopened = server::service(AppState::new(config(url), Db::connect(url)?)?);
    assert_eq!(
        checked_json(resolve(&reopened, &realm(20)).await, StatusCode::OK).await?,
        loaded
    );
    assert_eq!(
        cli_json(load_cli(url, &first, true)?)?,
        loaded,
        "retry preserves indexed_at and absolute expiry"
    );
    let mut updated = first.clone();
    updated["confirmed_at"] = json!(
        (entry.indexed_at - jiff::SignedDuration::from_secs(1))
            .utc_datetime()
            .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string()
    );
    updated["public_metadata"]["display_name"] = json!("Manual public updated");
    cli_json(load_cli(url, &updated, true)?)?;
    let rows_before = audit::verify_chain(db).await?.checked_rows;
    assert!(!load_cli(url, &first, true)?.status.success());
    let mut conflicting = updated.clone();
    conflicting["public_metadata"]["display_name"] = json!("conflicting same confirmation");
    assert!(!load_cli(url, &conflicting, true)?.status.success());
    for visibility in ["listed", "restricted", "unlisted", "invite_only", "secret"] {
        let mut input = confirmation(21, "Not public");
        input["discoverability"] = json!(visibility);
        assert!(!load_cli(url, &input, true)?.status.success());
    }
    for alteration in 0..4 {
        let mut input = confirmation(21, "Invalid confirmation");
        match alteration {
            0 => input["expires_at"] = json!("2000-01-01T00:00:00.000Z"),
            1 => input["confirmed_at"] = json!("2099-01-01T00:00:00.000Z"),
            2 => input["public_metadata"]["source_refs"] = json!([]),
            _ => input["operator_did"] = json!("ak:did_core:web:unverified-claim.test"),
        }
        assert!(!load_cli(url, &input, true)?.status.success());
    }
    assert_eq!(index_count(db, &realm(21)).await?, 0);
    assert_eq!(
        audit::verify_chain(db).await?.checked_rows,
        rows_before,
        "invalid/stale inputs have no audit or index effect"
    );
    let missing = not_found_body(resolve(&service, &realm(99)).await).await?;
    let mut prior = confirmation(23, "Superseded");
    prior["confirmed_at"] = json!(
        (arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_mins(10))
            .utc_datetime()
            .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string()
    );
    cli_json(load_cli(url, &prior, true)?)?;
    let short = confirmation(23, "Manual expiring");
    cli_json(load_cli(url, &short, true)?)?;
    checked_json(resolve(&service, &realm(23)).await, StatusCode::OK).await?;
    // Keep the original confirmation floor and move only the indexed interval
    // into the past. Process startup time must not decide the pre-expiry read.
    diesel::sql_query(
        "UPDATE directory_public_realm_entries
        SET indexed_at=confirmed_public_at, expires_at=confirmed_public_at + interval '1 second'
        WHERE realm_id=$1",
    )
    .bind::<diesel::sql_types::Text, _>(realm(23))
    .execute(&mut *db.get().await?)
    .await?;
    assert_eq!(
        not_found_body(resolve(&service, &realm(23)).await).await?,
        missing
    );
    cli_json(index_cli(
        url,
        &["remove", &realm(20), "--reason", "public state withdrawn"],
    )?)?;
    assert_eq!(
        not_found_body(resolve(&service, &realm(20)).await).await?,
        missing
    );
    assert!(
        !load_cli(url, &updated, true)?.status.success(),
        "late pre-removal input cannot resurrect the row"
    );
    updated["confirmed_at"] = json!(
        arkret_canonical::Timestamp::now()
            .utc_datetime()
            .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string()
    );
    cli_json(load_cli(url, &updated, true)?)?;
    checked_json(resolve(&service, &realm(20)).await, StatusCode::OK).await?;
    cli_json(index_cli(
        url,
        &["remove", &realm(24), "--reason", "unknown or private Realm"],
    )?)?;
    assert_eq!(
        not_found_body(resolve(&service, &realm(24)).await).await?,
        missing
    );
    assert!(!load_cli(url, &prior, true)?.status.success());
    // This schema is private to the test. Seed an expired entry beyond the
    // confirmation window alongside the recently expired, still fenced one.
    super::directory::seed_realms(db).await?;
    assert_eq!(index_count(db, &realm(4)).await?, 1);
    let purged = cli_json(index_cli(
        url,
        &["purge-expired", "--reason", "expired local entries"],
    )?)?;
    assert_eq!(purged["fenced"], 1);
    assert_eq!(purged["deleted"], 1);
    assert_eq!(index_count(db, &realm(4)).await?, 0);
    assert_eq!(index_count(db, &realm(23)).await?, 1);
    let repeated = cli_json(index_cli(
        url,
        &["purge-expired", "--reason", "repeat purge"],
    )?)?;
    assert_eq!(repeated["fenced"], 0);
    assert_eq!(repeated["deleted"], 0);
    assert!(!load_cli(url, &prior, true)?.status.success());
    assert_eq!(
        not_found_body(resolve(&service, &realm(23)).await).await?,
        missing
    );
    let fresh = confirmation(23, "Fresh");
    cli_json(load_cli(url, &fresh, true)?)?;
    checked_json(resolve(&service, &realm(23)).await, StatusCode::OK).await?;
    sql(db,&format!("INSERT INTO directory_public_realm_entries(realm_id,public_metadata,indexed_at,expires_at,confirmed_public_at) VALUES('{}','{{\"display_name\":\"Expired\"}}',now()-interval '26 hours',now()-interval '25 hours',now()-interval '26 hours')",realm(28))).await?;
    let elapsed = cli_json(index_cli(
        url,
        &["purge-expired", "--reason", "elapsed fence"],
    )?)?;
    assert_eq!(elapsed["deleted"], 1);
    assert_eq!(elapsed["fenced"], 0);
    assert_eq!(index_count(db, &realm(28)).await?, 0);
    assert_eq!(
        index_count(db, &realm(24)).await?,
        1,
        "live removal fence survives purge"
    );

    let role = format!("flagon_maintenance_{}", std::process::id());
    sql(
        db,
        &format!("CREATE ROLE {role} LOGIN PASSWORD '1amTester!'"),
    )
    .await?;
    let role_result=async {
        sql(db,&format!("GRANT USAGE ON SCHEMA {schema} TO {role}")).await?;
        sql(db,&format!("GRANT SELECT ON {schema}.directory_revision,{schema}.admin_tokens TO {role}")).await?;
        sql(db,&format!("GRANT SELECT ON {schema}.directory_public_realm_entries,{schema}.directory_audit TO {role}")).await?;
        let mut limited=url::Url::parse(url)?; limited.set_username(&role).unwrap(); limited.set_password(Some("1amTester!")).unwrap();
        assert!(db.check_runtime_role().await.is_err());
        sql(db,&format!("GRANT SELECT,INSERT,DELETE ON {schema}.directory_cursors,{schema}.directory_query_limits TO {role}")).await?;
        sql(db,&format!("GRANT UPDATE ON {schema}.directory_query_limits TO {role}")).await?;
        let runtime = Db::connect(limited.as_str())?;
        runtime.check_runtime_role().await?;
        let online = server::service(AppState::new(config(limited.as_str()), runtime)?);
        checked_json(search(&online,json!({"query":"Manual","limit":1})).await,StatusCode::OK).await?;
        drop(online);
        let row=confirmation(25,"Role-authorized public");
        let before=audit::verify_chain(db).await?.checked_rows;
        assert!(!load_cli(limited.as_str(),&row,true)?.status.success(),"read-only DB role cannot write");
        sql(db,&format!("GRANT UPDATE ON {schema}.directory_revision TO {role}")).await?;
        assert!(Db::connect(limited.as_str())?.check_runtime_role().await.is_err());
        sql(db,&format!("REVOKE ALL ON {schema}.directory_cursors,{schema}.directory_query_limits,{schema}.admin_tokens FROM {role}")).await?;
        sql(db,&format!("GRANT INSERT,UPDATE,DELETE ON {schema}.directory_public_realm_entries TO {role}")).await?;
        assert!(!load_cli(limited.as_str(),&row,true)?.status.success(),"missing audit privilege rolls back a successful index mutation");
        assert_eq!(index_count(db,&realm(25)).await?,0);
        assert_eq!(audit::verify_chain(db).await?.checked_rows,before);
        assert!(!index_cli(limited.as_str(),&["remove",&realm(20),"--reason","must roll back"])?.status.success());
        checked_json(resolve(&service,&realm(20)).await,StatusCode::OK).await?;
        sql(db,&format!("GRANT INSERT ON {schema}.directory_audit TO {role}")).await?;
        sql(db,&format!("GRANT USAGE ON SEQUENCE {schema}.directory_audit_audit_id_seq TO {role}")).await?;
        cli_json(load_cli(limited.as_str(),&row,true)?)?;
        let identity=diesel::sql_query("SELECT actor_id,authentication_method,detail FROM directory_audit ORDER BY audit_id DESC LIMIT 1")
            .get_result::<maintenance_rows::Identity>(&mut *db.get().await?).await?;
        assert!(identity.actor_id.is_none());
        assert_eq!(identity.authentication_method,"postgresql_role");
        assert_eq!(identity.detail["database_identity"]["role"],role);
        Ok::<_,anyhow::Error>(())
    }.await;
    sql(db, &format!("DROP OWNED BY {role}")).await?;
    sql(db, &format!("DROP ROLE {role}")).await?;
    role_result?;
    let older: server::index_maintenance::PublicIndexConfirmation =
        serde_json::from_value(confirmation(26, "Manual concurrent older"))?;
    let mut newer = older.clone();
    newer.confirmed_at += jiff::SignedDuration::from_millis(1);
    newer.public_metadata.display_name = "Manual concurrent newer".into();
    let (old_result, new_result) = tokio::join!(
        server::index_maintenance::execute(
            db,
            server::index_maintenance::MaintenanceCommand::Load {
                record: Box::new(older),
                confirm_public: true
            }
        ),
        server::index_maintenance::execute(
            db,
            server::index_maintenance::MaintenanceCommand::Load {
                record: Box::new(newer),
                confirm_public: true
            }
        )
    );
    let _ = old_result;
    new_result?;
    assert_eq!(
        checked_json(resolve(&service, &realm(26)).await, StatusCode::OK).await?["public_metadata"]
            ["display_name"],
        "Manual concurrent newer"
    );
    let chain = audit::verify_chain(db).await?;
    assert!(chain.ok);
    assert!(chain.checked_rows > rows_before);
    let public = checked_json(
        search(&service, json!({"query":"Manual"})).await,
        StatusCode::OK,
    )
    .await?;
    assert!(!public.to_string().contains("confirmed_public_at"));
    assert!(!public.to_string().contains("database_identity"));
    assert!(!public.to_string().contains("expires_at\":\"2000"));
    Ok(())
}

#[tokio::test]
async fn private_index_maintenance_in_isolation() -> Result<()> {
    isolated(async |db, state, url, schema| private_index_maintenance(db, state, url, schema).await)
        .await
}

#[tokio::test]
async fn invalid_locator_never_reaches_the_public_directory() -> Result<()> {
    isolated(async |db, state, url, _| verify_locator_rejection(db, state, url).await).await
}

async fn verify_locator_rejection(db: &Db, state: &AppState, url: &str) -> Result<()> {
    let service = server::service(state.clone());
    let before = audit::verify_chain(db).await?.checked_rows;
    let mut invalid = confirmation(41, "InvalidLocator");
    invalid["public_metadata"]["public_locator"] = json!("https://user@invalid.example");
    assert!(!load_cli(url, &invalid, true)?.status.success());
    assert_eq!(index_count(db, &realm(41)).await?, 0);
    assert_eq!(audit::verify_chain(db).await?.checked_rows, before);

    // Public requests accept selectors only. Directory metadata is maintained locally.
    for (op, body) in [
        (
            "search",
            json!({"query":"InvalidLocator","public_locator":"http://invalid.example"}),
        ),
        (
            "resolve",
            json!({"realm_id":realm(41),"public_locator":"http://invalid.example"}),
        ),
    ] {
        let response = Signed::new(op, body).request().send(&service).await;
        let problem = checked_json(response, StatusCode::UNPROCESSABLE_ENTITY).await?;
        assert_eq!(
            serde_json::from_value::<arkret_wire::Problem>(problem)?.code(),
            "schema_violation"
        );
    }

    sql(db, &format!(
        r#"INSERT INTO directory_public_realm_entries
            (realm_id,public_metadata,indexed_at,expires_at,confirmed_public_at)
            VALUES ('{}','{{"display_name":"InvalidLocator","public_locator":"http://invalid.example"}}',
            now(),now()+interval '1 hour',now())"#, realm(41)
    )).await?;
    for response in [
        search(&service, json!({"query":"InvalidLocator"})).await,
        resolve(&service, &realm(41)).await,
    ] {
        let error = checked_json(response, StatusCode::INTERNAL_SERVER_ERROR).await?;
        assert!(!error.to_string().contains("invalid.example"));
    }
    Ok(())
}
