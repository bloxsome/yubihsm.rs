//! Serve a `MockHsm` over HTTP, in the same way as `yubihsm-connector`.
//!
//! CI uses this to check that the tests for physical devices work, by running
//! them against it. See "Testing" in `README.md`.

use yubihsm::{
    connector::{http::Server, HttpConfig},
    Connector,
};

fn main() {
    let config = HttpConfig::default();
    let server = Server::new(&config, Connector::mockhsm()).unwrap();
    println!("serving a MockHsm at {config}");
    server.run().unwrap();
}
