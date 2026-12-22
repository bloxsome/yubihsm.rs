//! HTTP server which provides a `yubihsm-connector` compatible API.
//!
//! This is useful for when you'd like an application to talk to the YubiHSM2
//! directly, but still make use of utilities like `yubihsm-shell`.
//!
//! It's primarily intended for when a Rust application accessing the YubiHSM2
//! via USB would like to share access to it via HTTP.

// TODO(tarcieri): HTTPS support (needs `openssl`, would prefer `rustls`).
// The main use case is on localhost anyway so support is debatable

use super::config::HttpConfig;
use crate::{
    command::MAX_MSG_SIZE,
    connector::{Connector, Error, ErrorKind::AddrInvalid, Message},
    uuid,
};
use std::{
    io::{self, Read},
    process,
    time::Instant,
};
use tiny_http as http;

/// Largest request body accepted by `POST /connector/api`: a maximum-size
/// command plus its framing (3-byte header, session ID and 8-byte MAC).
const MAX_BODY_SIZE: usize = MAX_MSG_SIZE + 3 + 1 + 8;

/// HTTP response type
type Response = http::Response<io::Cursor<Vec<u8>>>;

/// `yubihsm-connector` compatible HTTP server
pub struct Server {
    /// Address to bind to
    addr: String,

    /// Port to listen on
    port: u16,

    /// HTTP server
    server: http::Server,

    /// YubiHSM2 connector
    connector: Connector,
}

impl Server {
    /// Create a new HTTP service which provides access to the YubiHSM2
    pub fn new(config: &HttpConfig, connector: Connector) -> Result<Server, Error> {
        let server = http::Server::http(format!("{}:{}", config.addr, config.port))
            .map_err(|e| format_err!(AddrInvalid, "couldn't create HTTP server: {}", e))?;

        info!(
            "yubihsm::http-server[{}:{}]: listening for connections",
            config.addr, config.port
        );

        Ok(Self {
            addr: config.addr.clone(),
            port: config.port,
            server,
            connector,
        })
    }

    /// Run the server's main loop, processing incoming requests.
    ///
    /// Only returns if the listening socket itself fails. Errors handling an
    /// individual request are reported to that client and logged.
    pub fn run(&self) -> Result<(), Error> {
        loop {
            self.handle_request()?;
        }
    }

    /// Handle an incoming HTTP request.
    ///
    /// Clients are untrusted, so a request which can't be served (malformed
    /// or oversized body, HSM error, client hanging up early) gets an error
    /// status and is logged. An `Err` is only returned when a request could
    /// not be received from the listening socket.
    pub fn handle_request(&self) -> Result<(), Error> {
        let mut request = self.server.recv()?;

        let result = match (request.method(), request.url()) {
            (http::Method::Get, "/connector/status") => self.status(),
            (http::Method::Post, "/connector/api") => self.api(&mut request),
            _ => Err(404),
        };

        let response = result.unwrap_or_else(|status| {
            http::Response::new(
                http::StatusCode::from(status),
                vec![],
                io::Cursor::new(vec![]),
                None,
                None,
            )
        });

        if let Err(e) = request.respond(response) {
            warn!(
                "yubihsm::http-server[{}:{}]: error sending response: {}",
                self.addr, self.port, e
            );
        }

        Ok(())
    }

    /// `GET /connector/status` - status page
    fn status(&self) -> Result<Response, u16> {
        info!(
            "yubihsm::http-server[{}:{}]: GET /connector/status",
            self.addr, self.port
        );

        let status = [
            ("status", "OK"),
            ("serial", "*"),
            ("version", env!("CARGO_PKG_VERSION")),
            ("pid", &process::id().to_string()),
            ("address", &self.addr),
            ("port", &self.port.to_string()),
        ];

        let body = status
            .iter()
            .map(|(k, v)| [*k, *v].join("="))
            .collect::<Vec<_>>()
            .join("\n");

        Ok(http::Response::from_string(body))
    }

    /// `POST /connector/api` - send message to the YubiHSM 2.
    ///
    /// On failure, returns the HTTP status code to respond with.
    fn api(&self, request: &mut http::Request) -> Result<Response, u16> {
        if request.body_length().is_some_and(|len| len > MAX_BODY_SIZE) {
            warn!(
                "yubihsm::http-server[{}:{}]: POST /connector/api - request body too large",
                self.addr, self.port
            );
            return Err(413);
        }

        // The declared length may be absent (chunked encoding), so also bound
        // how much we are willing to buffer.
        let mut body = Vec::new();
        let limit = MAX_BODY_SIZE as u64 + 1;

        if let Err(e) = request.as_reader().take(limit).read_to_end(&mut body) {
            warn!(
                "yubihsm::http-server[{}:{}]: POST /connector/api - error reading request: {}",
                self.addr, self.port, e
            );
            return Err(400);
        }

        if body.len() > MAX_BODY_SIZE {
            warn!(
                "yubihsm::http-server[{}:{}]: POST /connector/api - request body too large",
                self.addr, self.port
            );
            return Err(413);
        }

        let command_msg = Message::from(body);
        let command = command_msg.clone().parse().map_err(|e| {
            warn!(
                "yubihsm::http-server[{}:{}]: POST /connector/api - couldn't parse request: {}",
                self.addr, self.port, e
            );
            400u16
        })?;

        let started_at = Instant::now();
        let response_msg = self
            .connector
            .send_message(uuid::new_v4(), command_msg)
            .map_err(|e| {
                error!(
                    "yubihsm::http-server[{}:{}]: POST /connector/api - cmd:{:?} failed: {}",
                    self.addr, self.port, command.command_type, e
                );
                502u16
            })?;

        let session = command
            .session_id
            .map(|s| s.to_string())
            .unwrap_or_else(|| "none".to_owned());

        info!(
            "yubihsm::http-server[{}:{}]: POST /connector/api - session:{} cmd:{:?} t:{}ms",
            self.addr,
            self.port,
            session,
            command.command_type,
            started_at.elapsed().as_millis()
        );

        Ok(http::Response::from_data(response_msg.as_ref()))
    }
}

#[cfg(all(test, feature = "mockhsm"))]
mod tests {
    use super::*;
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
        thread,
    };

    /// Start a server backed by a MockHSM on a free local port
    fn server() -> Server {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let config = HttpConfig {
            addr: "127.0.0.1".to_owned(),
            port,
            ..Default::default()
        };

        Server::new(&config, Connector::mockhsm()).unwrap()
    }

    /// Send a raw request, have the server handle it, and return the status
    /// line of the response.
    fn status_of(server: &Server, request: Vec<u8>) -> String {
        let addr = format!("{}:{}", server.addr, server.port);

        let client = thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream.write_all(&request).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();

            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response.lines().next().unwrap_or_default().to_owned()
        });

        server
            .handle_request()
            .expect("a bad request must not be an error for the server");

        client.join().unwrap()
    }

    fn post(body: &[u8]) -> Vec<u8> {
        let mut request = format!(
            "POST /connector/api HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(body);
        request
    }

    /// One client's malformed request must not take the server down for
    /// everyone else: `run` returns on the first `Err` from `handle_request`.
    #[test]
    fn malformed_request_is_rejected_and_server_keeps_serving() {
        let server = server();

        assert!(status_of(&server, post(&[0x00])).contains("400"));

        let status =
            b"GET /connector/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        assert!(status_of(&server, status.to_vec()).contains("200"));
    }

    /// No valid message is larger than `MAX_BODY_SIZE`, so larger bodies are
    /// refused rather than buffered.
    #[test]
    fn oversized_request_body_is_rejected() {
        let server = server();
        let body = vec![0u8; MAX_BODY_SIZE + 1];
        assert!(status_of(&server, post(&body)).contains("413"));
    }

    /// The limit must also hold when the client doesn't declare a length.
    #[test]
    fn oversized_chunked_request_body_is_rejected() {
        let server = server();
        let size = MAX_BODY_SIZE + 1;

        let mut request = format!(
            "POST /connector/api HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Transfer-Encoding: chunked\r\n\r\n{size:x}\r\n"
        )
        .into_bytes();
        request.extend(std::iter::repeat_n(0u8, size));
        request.extend_from_slice(b"\r\n0\r\n\r\n");

        assert!(status_of(&server, request).contains("413"));
    }
}
