//! Announce this app's dedicated adapter credential through Supervisor discovery.

use ha_app_kit_runtime::ProxyPolicy;
use std::time::Duration;

pub use ha_app_kit_runtime::DiscoveryError;

#[derive(Clone)]
pub struct Supervisor(ha_app_kit_runtime::Supervisor);

impl Supervisor {
    pub fn from_environment() -> Result<Option<Self>, DiscoveryError> {
        Ok(
            ha_app_kit_runtime::Supervisor::from_environment("filevault", ProxyPolicy::Direct)?
                .map(Self),
        )
    }

    pub async fn announce(&self, integration_token: &str) -> Result<(), DiscoveryError> {
        self.0.announce(integration_token).await
    }

    pub async fn run(
        self,
        integration_token: String,
        mut stopped: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! { _=stopped.changed()=>break, _=self.announce(&integration_token)=>{} }
            tokio::select! { _=stopped.changed()=>break, _=tokio::time::sleep(Duration::from_secs(60))=>{} }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::supervisor::Supervisor;
    use crate::{
        api::{self, Access, Context},
        credentials::Credentials,
    };
    use sha2::{Digest, Sha256};
    use std::sync::Arc;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    fn server(
        replies: Vec<(u16, String)>,
    ) -> (String, mpsc::Receiver<String>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            for (status, body) in replies {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(error) => panic!("accept request: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut bytes = Vec::new();
                let header_end = loop {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    bytes.push(byte[0]);
                    if bytes.ends_with(b"\r\n\r\n") {
                        break bytes.len();
                    }
                };
                let headers = String::from_utf8(bytes.clone()).unwrap();
                let length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|value| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                bytes.resize(header_end + length, 0);
                stream.read_exact(&mut bytes[header_end..]).unwrap();
                tx.send(String::from_utf8(bytes).unwrap()).unwrap();
                write!(stream, "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        (origin, rx, worker)
    }

    #[tokio::test]
    async fn runtime_announcer_pairs_only_a_read_only_credential() {
        let directory = tempfile::tempdir().unwrap();
        let credential =
            Credentials::load_or_create(&directory.path().join("credentials.json")).unwrap();
        let api = api::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(Context::new(Access::Status {
                token_hash: Sha256::digest(&credential.integration).into(),
            })),
        )
        .unwrap();
        let (origin, requests, worker) = server(vec![
            (
                200,
                r#"{"result":"ok","data":{"hostname":"fixture-filevault"}}"#.into(),
            ),
            (
                200,
                r#"{"result":"ok","data":{"uuid":"fixture-discovery"}}"#.into(),
            ),
        ]);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let run = tokio::spawn(
            Supervisor(
                ha_app_kit_runtime::Supervisor::for_loopback(
                    "filevault",
                    "supervisor-dummy-token".into(),
                    origin.trim_start_matches("http://").parse().unwrap(),
                )
                .unwrap(),
            )
            .run(credential.integration, stopped),
        );
        let receiver = tokio::task::spawn_blocking(move || {
            let _ = requests.recv().unwrap();
            requests.recv().unwrap()
        });
        let request = receiver.await.unwrap();
        let body: serde_json::Value =
            serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["service"], "filevault");
        let token = body["config"]["token"].as_str().unwrap();
        let client = reqwest::Client::new();
        let url = format!("http://{}", api.local_addr());
        let system: serde_json::Value = client
            .get(format!("{url}/v1/system"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(system["credential_role"], "integration");
        assert_eq!(
            client
                .post(format!("{url}/v1/unlock"))
                .bearer_auth(token)
                .body("DUMMY_SENTINEL")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        stop.send(true).unwrap();
        run.await.unwrap();
        worker.join().unwrap();
        api.close().await.unwrap();
    }
}
