use super::nntp::Client as NntpClient;
use super::parser::Nzb;
use anyhow::{Result, anyhow};
use std::sync::Arc;
use std::time::Duration;

const MAX_CONNECTIONS_PER_SERVER: usize = 32;
const MAX_TOTAL_CONNECTIONS: usize = 64;
/// Upper bound on how long a single segment fetch may wait for a pooled
/// connection before failing the stream request instead of hanging forever.
const POOL_WAIT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct NzbConfig {
    pub servers: Vec<NzbServerConfig>,
    pub nzb_url: String, // Keep track of source
}

#[derive(Clone, Debug)]
pub struct NzbServerConfig {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub ssl: bool,
    pub connections: u32,
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct NzbSession {
    pub key: String,
    pub config: NzbConfig,
    pub nzb: Arc<Nzb>,
    pub created: std::time::Instant,
    pool: async_channel::Sender<NntpClient>,
    pool_receiver: async_channel::Receiver<NntpClient>,
}

impl NzbSession {
    pub async fn new(key: String, config: NzbConfig, nzb_content: String) -> Result<Self> {
        if config.servers.is_empty() {
            return Err(anyhow!("No NZB server configured"));
        }
        let nzb = super::parser::parse_nzb_xml(&nzb_content)?;

        let total_connections: usize = config
            .servers
            .iter()
            .map(|s| (s.connections as usize).clamp(1, MAX_CONNECTIONS_PER_SERVER))
            .sum::<usize>()
            .clamp(1, MAX_TOTAL_CONNECTIONS);
        let (tx, rx) = async_channel::bounded(total_connections);

        let config_clone = config.clone();
        let tx_clone = tx.clone();

        tokio::spawn(async move {
            let mut spawned = 0usize;
            for server in &config_clone.servers {
                let per_server = (server.connections as usize).clamp(1, MAX_CONNECTIONS_PER_SERVER);
                for _ in 0..per_server {
                    if spawned >= total_connections {
                        return;
                    }
                    spawned += 1;
                    match connect_authenticated(server).await {
                        Ok(client) => {
                            let _ = tx_clone.send(client).await;
                        }
                        Err(e) => {
                            tracing::error!("Failed to connect to NNTP {}: {}", server.host, e);
                        }
                    }
                }
            }
        });

        Ok(Self {
            key,
            config,
            nzb: Arc::new(nzb),
            created: std::time::Instant::now(),
            pool: tx,
            pool_receiver: rx,
        })
    }

    pub async fn fetch_segment(&self, message_id: &str) -> Result<Vec<u8>> {
        let mut client =
            match tokio::time::timeout(POOL_WAIT_TIMEOUT, self.pool_receiver.recv()).await {
                Ok(Ok(client)) => client,
                Ok(Err(_)) => return Err(anyhow!("Connection pool closed")),
                Err(_) => {
                    return Err(anyhow!(
                        "Timed out waiting for an NNTP connection from the pool"
                    ));
                }
            };

        let result = client.fetch_body(message_id).await;

        match result {
            Ok(data) => {
                let _ = self.pool.send(client).await;
                Ok(data)
            }
            Err(e) => {
                tracing::warn!("Failed to fetch article: {}", e);
                // The connection may be desynchronised or dead; drop it and
                // asynchronously replenish the pool so later segments do not
                // starve or block forever waiting for a slot.
                spawn_pool_replacement(self.pool.clone(), self.config.servers.clone());
                Err(e)
            }
        }
    }

    pub fn stream_file(&self, filename: &str) -> Result<super::stream::NzbFileStream> {
        // Prefer an exact subject match, then fall back to the Stremio-style
        // substring match used by existing clients.
        let exact = self.nzb.files.iter().find(|f| {
            f.subject == filename
                || f.subject
                    .rsplit(['/', '\\'])
                    .next()
                    .is_some_and(|tail| tail == filename)
        });
        if let Some(file) = exact {
            return Ok(super::stream::NzbFileStream::new(
                Arc::new(self.clone()),
                file.clone(),
            ));
        }
        // Find file
        let file = self.nzb.files.iter().find(|f| {
            // Very naive match: subject contains filename
            f.subject.contains(filename)
        });

        if let Some(file) = file {
            // Ensure self is cheap to clone (Arc fields)
            Ok(super::stream::NzbFileStream::new(
                Arc::new(self.clone()),
                file.clone(),
            ))
        } else {
            Err(anyhow!("File not found in NZB: {}", filename))
        }
    }
}

async fn connect_authenticated(server: &NzbServerConfig) -> Result<NntpClient> {
    let mut client = NntpClient::connect(&server.host, server.port, server.ssl).await?;
    if let (Some(user), Some(pass)) = (&server.user, &server.pass) {
        client.authenticate(user, pass).await?;
    }
    Ok(client)
}

fn spawn_pool_replacement(pool: async_channel::Sender<NntpClient>, servers: Vec<NzbServerConfig>) {
    tokio::spawn(async move {
        for attempt in 0..3u32 {
            for server in &servers {
                match connect_authenticated(server).await {
                    Ok(client) => {
                        // If the session has been dropped the channel is closed
                        // and the replacement connection is dropped with it.
                        let _ = pool.send(client).await;
                        return;
                    }
                    Err(e) => {
                        tracing::warn!(
                            host = %server.host,
                            attempt,
                            error = %e,
                            "Failed to replenish NNTP connection"
                        );
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500 * u64::from(attempt + 1))).await;
        }
        tracing::error!("Could not replenish the NNTP connection pool after retries");
    });
}
