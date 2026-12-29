//! Authorized search / resolve handlers — spec §9.

pub(crate) mod shared;

use salvo::prelude::Response;

use crate::error::ApiErrorCode;

pub(crate) fn render_cursor_error(
    response: &mut Response,
    error: arkret_server::CursorAuthorityError,
) {
    match error {
        arkret_server::CursorAuthorityError::ParamInvalid(message) => {
            ApiErrorCode::CursorInvalid.render(response, message);
        }
        arkret_server::CursorAuthorityError::Expired => {
            ApiErrorCode::CursorExpired.render(response, "cursor has expired");
        }
        arkret_server::CursorAuthorityError::IntegrityInvalid => {
            ApiErrorCode::CursorIntegrityInvalid.render(response, "cursor integrity check failed");
        }
    }
}

pub mod admin;
pub mod describe;
pub mod rate_limit;
pub mod realm;

#[cfg(test)]
mod cursor_error_tests {
    use salvo::test::ResponseExt;

    use super::*;

    #[tokio::test]
    async fn cursor_stages_render_typed_problem_codes() {
        use arkret_server::CursorAuthorityError;
        for (error, code, reason, status) in [
            (
                CursorAuthorityError::ParamInvalid("invalid wire".into()),
                "invalid_request",
                "cursor_invalid",
                400,
            ),
            (
                CursorAuthorityError::Expired,
                "stream_resync_required",
                "cursor_expired",
                409,
            ),
            (
                CursorAuthorityError::IntegrityInvalid,
                "stream_resync_required",
                "cursor_integrity_invalid",
                400,
            ),
        ] {
            let mut response = Response::new();
            render_cursor_error(&mut response, error);
            assert_eq!(response.status_code.unwrap().as_u16(), status);
            let problem: arkret_wire::Problem = response.take_json().await.unwrap();
            assert_eq!(problem.status, status);
            assert_eq!(problem.code(), code);
            assert_eq!(problem.diagnostic_code(), reason);
            assert!(problem.error_code().is_some());
        }
    }
}
