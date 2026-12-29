use std::rc::Rc;

use gloo_net::http::{Request, Response};
use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;

pub async fn get_admin<T: DeserializeOwned>(
    base_url: Rc<str>,
    token: Rc<str>,
    path: &'static str,
    parameters: Vec<(&'static str, String)>,
) -> Result<T, String> {
    let url = format!("{}/_flagon/admin/{}", base_url.trim_end_matches('/'), path);
    let request = Request::get(&url)
        .query(parameters.iter().map(|(key, value)| (*key, value.as_str())))
        .build()
        .map_err(|error| error.to_string())?;
    let token = token.trim();
    if !token.is_empty() {
        #[cfg(target_arch = "wasm32")]
        let token = credential(token, &request.url())?;
        request
            .headers()
            .set("Authorization", &format!("Bearer {token}"));
    }
    decode_response(request.send().await.map_err(|error| error.to_string())?).await
}

#[cfg(target_arch = "wasm32")]
fn credential(token: &str, url: &str) -> Result<String, String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let Some(raw) = token.strip_prefix("key:") else {
        return Ok(token.to_owned());
    };
    let (id, encoded) = raw
        .split_once(':')
        .filter(|(id, secret)| flagon_contracts::admin_key_id_valid(id) && !secret.is_empty())
        .ok_or("Expected key:<id>:<base64 secret>")?;
    let secret = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .map_err(|_| "Invalid signing key")?;
    if secret.len() < flagon_contracts::MIN_ADMIN_KEY_BYTES {
        return Err("Use a signing key of at least 32 bytes".to_owned());
    }
    let url = web_sys::Url::new(url).map_err(|_| "Invalid API base")?;
    let target = format!("{}{}", url.pathname(), url.search());
    let mut random = [0u8; 16];
    web_sys::window()
        .ok_or("Missing browser window")?
        .crypto()
        .and_then(|crypto| crypto.get_random_values_with_u8_array(&mut random))
        .map_err(|_| "Unable to generate request nonce")?;
    let nonce = format!("{:032x}", u128::from_be_bytes(random));
    let ts = arkret_canonical::Timestamp::now().as_second();
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret).map_err(|_| "Invalid signing key")?;
    mac.update(flagon_contracts::admin_signing_input(id, ts, &nonce, "GET", &target).as_bytes());
    let tag = STANDARD_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("hmac:{id}:{ts}:{nonce}:{tag}"))
}

async fn decode_response<T: DeserializeOwned>(response: Response) -> Result<T, String> {
    let status = response.status();
    if response.ok() {
        response
            .json()
            .await
            .map_err(|error| format!("decode response: {error}"))
    } else {
        let body = response.text().await.unwrap_or_default();
        Err(format!("HTTP {status}: {}", truncate(&body, 320)))
    }
}

pub fn compact_json(value: &JsonValue) -> String {
    // Stop serialization as soon as the preview has enough bytes, even for
    // a single large string. Leave space for a full extra Unicode scalar.
    const LIMIT: usize = 220;
    let mut bytes = [0u8; 4 * (LIMIT + 1)];
    let mut out = bytes.as_mut_slice();
    if let Err(error) = serde_json::to_writer(&mut out, value)
        && !error.is_io()
    {
        return "null".to_owned();
    }
    let remaining = out.len();
    let prefix = &bytes[..bytes.len() - remaining];
    let text = std::str::from_utf8(prefix).unwrap_or_else(|err| {
        std::str::from_utf8(&prefix[..err.valid_up_to()]).expect("valid JSON prefix")
    });
    truncate(text, LIMIT)
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().nth(max).is_none() {
        value.to_string()
    } else {
        let mut out: String = value.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_details_bound_unicode_scalars_without_corrupting_text() {
        for value in ["🙂".repeat(15000), "x".repeat(9000), "\n界".repeat(8000)] {
            let detail = serde_json::json!({"reason":value});
            let expected = truncate(&serde_json::to_string(&detail).unwrap(), 220);
            assert_eq!(compact_json(&detail), expected);
        }
        let text = compact_json(&serde_json::json!({"reason":"秘密🙂".repeat(100)}));
        assert_eq!(text.chars().count(), 220);
        assert!(text.ends_with("..."));
        assert!(!text.contains('�'));
        assert_eq!(
            compact_json(&serde_json::json!({"count":2})),
            "{\"count\":2}"
        );
    }
    #[test]
    fn response_excerpt_preserves_short_and_boundary_strings() {
        assert_eq!(truncate("", 0), "");
        assert_eq!(truncate("秘密", 2), "秘密");
        assert_eq!(truncate(&"界".repeat(321), 320).chars().count(), 320);
    }
}
