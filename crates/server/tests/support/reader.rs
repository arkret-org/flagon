//! Exercise the real service-to-service signature path, including exact request bytes.
use arkret_signatures::http_signature as sig;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use salvo::test::{RequestBuilder, TestClient};
use serde_json::{Value, json};

const METHOD: &str = "did:web:reader.test#directory";
const OTHER: &str = "did:web:second.test#directory";
const SEED: [u8; 32] = [62; 32];

pub fn pins() -> String {
    let key = sig::signing_key_from_seed(&SEED);
    json!([{
        "verification_method": METHOD,
        "trust_domain": "ak:trust_domain:local.test",
        "public_key": URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes()),
    }, {
        "verification_method": OTHER,
        "trust_domain": "ak:trust_domain:local.test",
        "public_key": URL_SAFE_NO_PAD.encode(sig::signing_key_from_seed(&[63;32]).verifying_key().as_bytes()),
    }])
    .to_string()
}

pub struct Signed {
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Signed {
    pub fn raw(action: &str, body: String, now: i64) -> Self {
        Self::from_reader(action, body, now, METHOD, &SEED)
    }

    pub fn from_reader(
        action: &str,
        body: String,
        now: i64,
        method: &str,
        seed: &[u8; 32],
    ) -> Self {
        let path = format!("/_arkret/find/directory/realms/{action}");
        let digest =
            sig::ContentDigest::compute(body.as_bytes(), sig::ContentDigestAlgorithm::Sha256);
        let mut parts = sig::SignedRequestParts {
            method: "POST".into(),
            target_uri: format!("https://directory.test{path}"),
            authority: "directory.test".into(),
            path,
            headers: vec![
                (
                    "source-service-id".into(),
                    method
                        .split_once('#')
                        .unwrap()
                        .0
                        .replacen("did:", "ak:did_core:", 1),
                ),
                (
                    "destination-service-id".into(),
                    "ak:did_core:web:directory.test".into(),
                ),
                ("content-digest".into(), digest.wire_value.clone()),
            ],
            body_digest: Some(digest.wire_value),
        };
        let signed = sig::sign_http_message_for_scenario(
            &parts,
            sig::HttpSignatureScenario::ServiceToServiceV1,
            &["content-digest"],
            "reader",
            method,
            now,
            &sig::signing_key_from_seed(seed),
        )
        .unwrap();
        parts
            .headers
            .push(("signature-input".into(), signed.signature_input_header));
        parts
            .headers
            .push(("signature".into(), signed.signature_header));
        Self {
            target: parts.target_uri,
            headers: parts.headers,
            body,
        }
    }

    pub fn new(action: &str, body: Value) -> Self {
        Self::raw(
            action,
            arkret_canonical::canonical::canonical_json_string(&body).unwrap(),
            jiff::Timestamp::now().as_second(),
        )
    }

    pub fn request(&self) -> RequestBuilder {
        let mut request = TestClient::post(&self.target).raw_json(self.body.clone());
        for (name, value) in &self.headers {
            let name = salvo::http::HeaderName::from_bytes(name.as_bytes()).unwrap();
            request = request.add_header(name, value.clone(), true);
        }
        request
    }
}
