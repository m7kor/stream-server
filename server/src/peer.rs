use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::request::Parts,
};
use std::{convert::Infallible, net::SocketAddr};

/// Like `ConnectInfo<SocketAddr>`, but yields `None` when the request did not
/// arrive over a socket — i.e. when an embedder dispatched it through the
/// in-process router returned by [`crate::build_router`].
///
/// TCP requests always carry `ConnectInfo` because the server serves with
/// `into_make_service_with_connect_info`. Handlers that apply an extra
/// loopback-only restriction use this extractor and treat a missing peer
/// (in-process dispatch, already past the token/origin guard) as local.
pub(crate) struct OptionalPeer(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for OptionalPeer {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0),
        ))
    }
}

impl OptionalPeer {
    pub(crate) fn is_local(&self) -> bool {
        self.0.is_none_or(|addr| addr.ip().is_loopback())
    }
}
