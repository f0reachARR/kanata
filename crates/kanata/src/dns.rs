//! `fake-ip`: per-client assignments of addresses from a reserved range to names.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use ipnet::IpNet;
use kanata_store::Store;

/// The `fake-ip` assignments, with an in-memory copy of the store.
pub struct FakeIp {
    pub range: IpNet,
    pub range6: Option<IpNet>,
    store: Arc<dyn Store>,
    /// (client, address) → name.
    cache: Mutex<HashMap<(String, IpAddr), String>>,
}

impl FakeIp {
    pub fn new(range: IpNet, range6: Option<IpNet>, store: Arc<dyn Store>) -> Self {
        Self {
            range,
            range6,
            store,
            cache: Mutex::default(),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.range.contains(&ip) || self.range6.is_some_and(|r| r.contains(&ip))
    }

    /// The name a client's address was assigned to.
    pub async fn lookup(&self, client: &str, ip: IpAddr) -> Option<String> {
        if let Some(name) = self
            .cache
            .lock()
            .expect("lock")
            .get(&(client.to_string(), ip))
        {
            return Some(name.clone());
        }
        let name = self.store.fake_ip_lookup(client, ip).await.ok().flatten()?;
        self.cache
            .lock()
            .expect("lock")
            .insert((client.to_string(), ip), name.clone());
        Some(name)
    }

    pub fn forget(&self, client: &str) {
        self.cache
            .lock()
            .expect("lock")
            .retain(|(c, _), _| c != client);
    }
}
