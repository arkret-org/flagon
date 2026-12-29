//! Wire-form error codes for flagon.
//!
//! The read-only query and admin faces use canonical Arkret codes.

pub(crate) use arkret_server::salvo::render_problem;
use salvo::http::StatusCode;
use salvo::prelude::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ApiErrorCode {
    JsonInvalid,
    QueryInvalid,
    SchemaViolation,
    ParamInvalid,
    CursorInvalid,
    CursorExpired,
    CursorIntegrityInvalid,
    Unauthenticated,
    NotFound,
    RateLimited,
    UnrecognizedEndpoint,
    InternalError,
}

impl ApiErrorCode {
    fn mapping(self) -> (&'static str, StatusCode) {
        match self {
            Self::JsonInvalid => (
                arkret_wire::ReasonCode::JSON_INVALID,
                StatusCode::BAD_REQUEST,
            ),
            Self::QueryInvalid => (
                arkret_wire::ReasonCode::QUERY_INVALID,
                StatusCode::BAD_REQUEST,
            ),
            Self::SchemaViolation => (
                arkret_wire::ErrorCode::SCHEMA_VIOLATION,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            Self::ParamInvalid => (
                arkret_wire::ReasonCode::PARAM_INVALID,
                StatusCode::BAD_REQUEST,
            ),
            Self::CursorInvalid => (
                arkret_wire::ReasonCode::CURSOR_INVALID,
                StatusCode::BAD_REQUEST,
            ),
            Self::CursorExpired => (
                arkret_wire::ReasonCode::CURSOR_EXPIRED,
                StatusCode::CONFLICT,
            ),
            Self::CursorIntegrityInvalid => (
                arkret_wire::ReasonCode::CURSOR_INTEGRITY_INVALID,
                StatusCode::BAD_REQUEST,
            ),
            Self::Unauthenticated => (
                arkret_wire::ErrorCode::UNAUTHENTICATED,
                StatusCode::UNAUTHORIZED,
            ),
            Self::NotFound => (arkret_wire::ErrorCode::NOT_FOUND, StatusCode::NOT_FOUND),
            Self::RateLimited => (
                arkret_wire::ErrorCode::RATE_LIMITED,
                StatusCode::TOO_MANY_REQUESTS,
            ),
            Self::UnrecognizedEndpoint => (
                arkret_wire::ReasonCode::UNRECOGNIZED_ENDPOINT,
                StatusCode::NOT_FOUND,
            ),
            Self::InternalError => (
                arkret_wire::ErrorCode::INTERNAL_ERROR,
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        }
    }

    pub fn wire_code(self) -> &'static str {
        self.mapping().0
    }

    pub fn http_status(self) -> StatusCode {
        let (code, fallback) = self.mapping();
        arkret_wire::error_code_http_status(code)
            .and_then(|status| StatusCode::from_u16(status).ok())
            .unwrap_or(fallback)
    }

    /// Render the canonical Arkret error envelope and set its HTTP status.
    pub fn render(self, res: &mut Response, message: impl Into<String>) {
        render_problem(
            res,
            self.http_status(),
            arkret_wire::Problem::from_code(self.wire_code(), message)
                .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:")),
        );
    }
}
