//! Persistent HTTP connection to `yubihsm-connector`

use super::{client, config::HttpConfig};
use crate::connector::{self, Connection};
use uuid::Uuid;

/// Connection to YubiHSM via HTTP requests to `yubihsm-connector`.
///
/// The `yubihsm-connector` service is a small HTTP(S) service which exposes a
/// YubiHSM 2 to a network, allowing several clients using it concurrently.
///
/// This connection communicates with a YubiHSM 2 via `yubihsm-connector`. For
/// more information on `yubihsm-connector`, see:
///
/// <https://developers.yubico.com/YubiHSM2/Component_Reference/yubihsm-connector/>
pub struct HttpConnection {
    /// HTTP connection
    connection: client::Connection,
}

impl HttpConnection {
    /// Open a connection to a `yubihsm-connector` service
    pub(crate) fn open(config: &HttpConfig) -> Result<Self, connector::Error> {
        let connection = client::Connection::open(
            &config.addr,
            config.port,
            &client::ConnectionOptions {
                timeout: std::time::Duration::from_millis(config.timeout_ms),
            },
        )?;

        Ok(HttpConnection { connection })
    }

    /// Make an HTTP POST request to a `yubihsm-connector` service
    pub(super) fn post(
        &self,
        path: &str,
        _uuid: Uuid,
        body: &[u8],
    ) -> Result<Vec<u8>, connector::Error> {
        // TODO: send UUID as `X-Request-ID` header, zero copy body creation
        Ok(self
            .connection
            .post(path, &client::request::Body::new(body))?
            .into_vec())
    }
}

impl Connection for HttpConnection {
    /// `POST /connector/api` with a given command message
    fn send_message(
        &self,
        uuid: Uuid,
        cmd: connector::Message,
    ) -> Result<connector::Message, connector::Error> {
        self.post("/connector/api", uuid, cmd.as_ref())
            .map(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::TcpListener,
        time::{Duration, Instant},
    };

    /// A connector that accepts a connection but never replies must not hold
    /// the caller for longer than the configured timeout.
    #[test]
    fn configured_timeout_is_honored() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let config = HttpConfig {
            addr: "127.0.0.1".to_owned(),
            port: listener.local_addr().unwrap().port(),
            timeout_ms: 200,
        };

        let connection = HttpConnection::open(&config).unwrap();
        let start = Instant::now();
        let result = connection.post("/connector/api", Uuid::nil(), b"");

        assert!(result.is_err());
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    }
}
