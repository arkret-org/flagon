//! Admission for registered HTTP operations only. Never use a query body to select a key.
use arkret_server::http_selector::{self, SelectorError};
use arkret_signatures::http_signature::{self as sig, HttpSignatureScenario, SignaturePolicyError};
use arkret_wire::{ErrorCode, ReasonCode, ServiceOperationId, WireBodyClass};
use salvo::prelude::{Depot, Request, Response, StatusCode};

use crate::error::{ApiErrorCode, render_problem};
use crate::query::rate_limit;
use crate::{AppConfig, AppState};

fn reject(res: &mut Response, status: StatusCode, code: &'static str) -> bool {
    render_problem(
        res,
        status,
        arkret_wire::Problem::from_code(code, "directory request rejected")
            .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:")),
    );
    false
}

pub(super) async fn admit(
    operation: ServiceOperationId,
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) -> bool {
    let mut total = 0;
    if req
        .uri()
        .path_and_query()
        .is_some_and(|p| p.as_str().len() > 8192)
        || req.headers().iter().any(|(name, value)| {
            total += name.as_str().len() + value.len();
            value.len() > 8192 || total > 32768
        })
    {
        return reject(
            res,
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::PAYLOAD_TOO_LARGE,
        );
    }
    let signed = matches!(
        operation,
        ServiceOperationId::FindDirectoryRealmReadSearchV1
            | ServiceOperationId::FindDirectoryRealmReadResolveV1
    );
    let body = if signed {
        if req.headers().contains_key("content-encoding") {
            return reject(
                res,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                ReasonCode::UNSUPPORTED_CONTENT_ENCODING,
            );
        }
        let limit = WireBodyClass::NonStreamingJsonOperation {
            max_canonical_body_bytes: operation.descriptor().max_canonical_body_bytes,
        }
        .canonical_byte_limit();
        if req.headers().get_all("content-length").iter().any(|h| {
            h.to_str()
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .is_none_or(|n| n > limit)
        }) {
            return reject(
                res,
                StatusCode::PAYLOAD_TOO_LARGE,
                ErrorCode::PAYLOAD_TOO_LARGE,
            );
        }
        match req.payload_with_max_size(limit).await {
            Ok(bytes) => Some(bytes.clone()),
            Err(salvo::http::ParseError::PayloadTooLarge) => {
                return reject(
                    res,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    ErrorCode::PAYLOAD_TOO_LARGE,
                );
            }
            Err(_) => {
                ApiErrorCode::JsonInvalid.render(res, "unable to read directory request body");
                return false;
            }
        }
    } else {
        None
    };

    match http_selector::check(
        operation,
        req.headers().keys().map(|n| n.as_str()),
        false,
        false,
    ) {
        Ok(()) => {}
        Err(SelectorError::SignatureRequired) => {
            return reject(
                res,
                StatusCode::UNAUTHORIZED,
                ReasonCode::HTTP_SIGNATURE_REQUIRED,
            );
        }
        Err(_) => {
            ApiErrorCode::Unauthenticated.render(res, "unrecognized authentication method");
            return false;
        }
    }
    let Some(body) = body else {
        return true;
    };
    let Ok(state) = depot.get_typed::<AppState>() else {
        ApiErrorCode::InternalError.render(res, "AppState not injected");
        return false;
    };
    if !rate_limit::enforce_query_rate_limit(req, res, state).await {
        return false;
    }
    let (reader, digest) = match verify(req, &body, state.config()) {
        Ok(verified) => verified,
        Err(code) => return reject(res, StatusCode::UNAUTHORIZED, code),
    };
    match rate_limit::claim_transport_nonce(state, res, &digest).await {
        Some(true) => {
            depot.insert_typed(reader);
            true
        }
        Some(false) => reject(
            res,
            StatusCode::UNAUTHORIZED,
            ReasonCode::HTTP_SIGNATURE_INVALID,
        ),
        None => false,
    }
}

const INVALID: &str = ReasonCode::HTTP_SIGNATURE_INVALID;

fn verify(
    req: &Request,
    body: &[u8],
    cfg: &AppConfig,
) -> Result<(crate::query::realm::VerifiedReader, String), &'static str> {
    let one = |name: &str| {
        let mut values = req.headers().get_all(name).iter();
        let first = values
            .next()
            .map(|v| v.to_str().map_err(|_| INVALID))
            .transpose()?;
        if values.next().is_some() {
            return Err(INVALID);
        }
        Ok(first)
    };
    let source = one("source-service-id")?.ok_or(INVALID)?;
    if one("destination-service-id")? != Some(cfg.service_id.as_str())
        || one("provider-id")?.is_some()
        || one("mimi-room-uri")?.is_some()
    {
        return Err(INVALID);
    }
    let base: salvo::http::uri::Uri = cfg.public_base_url.parse().map_err(|_| INVALID)?;
    let authority = base.authority().ok_or(INVALID)?.as_str();
    if req
        .uri()
        .authority()
        .map(|a| a.as_str())
        .or(one("host")?)
        .is_none_or(|a| !a.eq_ignore_ascii_case(authority))
    {
        return Err(INVALID);
    }
    let target = format!(
        "{}://{authority}{}",
        base.scheme_str().ok_or(INVALID)?,
        req.uri().path_and_query().ok_or(INVALID)?
    );
    let mut conditionals = vec!["content-digest"];
    if one("idempotency-key")?.is_some() {
        conditionals.push("idempotency-key");
    }
    let source_domain = one("source-trust-domain")?;
    match (source_domain, one("destination-trust-domain")?) {
        (None, None) => {}
        (Some(s), Some(d)) if s != d && d == cfg.trust_domain => {
            conditionals.extend(["source-trust-domain", "destination-trust-domain"]);
        }
        _ => return Err(INVALID),
    }
    let input = sig::parse_signature_input(one("signature-input")?.ok_or(INVALID)?).map_err(
        |err| match err {
            sig::SignatureError::MissingSignatureInputParameter("created" | "expires")
            | sig::SignatureError::InvalidSignatureInputParameter("created" | "expires") => {
                ReasonCode::SIGNATURE_WINDOW_INVALID
            }
            _ => INVALID,
        },
    )?;
    if input.algorithm != "ed25519"
        || sig::parse_signature_header(one("signature")?.ok_or(INVALID)?, &input.label)
            .map_err(|_| INVALID)?
            .len()
            != 64
    {
        return Err(INVALID);
    }
    let policy = sig::SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::ServiceToServiceV1,
        &conditionals,
    )
    .map_err(|_| INVALID)?;
    let now = jiff::Timestamp::now().as_second();
    policy
        .validate(&input, one("content-digest")?, now)
        .map_err(|err| match err {
            SignaturePolicyError::InvalidValidityWindow
            | SignaturePolicyError::CreatedInFuture
            | SignaturePolicyError::CreatedTooOld
            | SignaturePolicyError::Expired => ReasonCode::SIGNATURE_WINDOW_INVALID,
            _ => INVALID,
        })?;
    let headers = req
        .headers()
        .iter()
        .map(|(k, v)| Ok((k.as_str(), v.to_str().map_err(|_| INVALID)?)))
        .collect::<Result<Vec<_>, &'static str>>()?;
    sig::verify_http_content_digest(headers.iter().copied(), body, true).map_err(|_| INVALID)?;
    sig::validate_signed_canonical_json_body(false, body).map_err(|_| INVALID)?;

    let pin = cfg.reader_keys.get(&input.key_id).ok_or(INVALID)?;
    if pin.source.as_str() != source
        || pin.domain.as_str() != source_domain.unwrap_or(&cfg.trust_domain)
    {
        return Err(INVALID);
    }
    let key = sig::public_key_from_bytes(&pin.bytes).map_err(|_| INVALID)?;
    let verified = sig::verify_signed_http_message(
        req.method().as_str(),
        &target,
        authority,
        req.uri().path(),
        headers,
        body,
        &key,
        &policy,
        now,
    )
    .map_err(|_| INVALID)?;
    let proof = verified.signature_input;
    Ok((
        crate::query::realm::VerifiedReader {
            source: pin.source.clone(),
            domain: pin.domain.clone(),
        },
        arkret_canonical::canonical::sha256_hex_from_slices(&[
            source.as_bytes(),
            b"\0",
            proof.key_id.as_bytes(),
            b"\0",
            proof.nonce.as_bytes(),
        ]),
    ))
}
