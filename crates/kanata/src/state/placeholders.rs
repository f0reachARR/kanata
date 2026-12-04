//! Issued placeholders, copied from the store.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::Result;
use kanata_policy::Effective;
use kanata_policy::eval::Placeholder;
use kanata_store::{PlaceholderKey, Store};
use rand::Rng as _;
use rand::distr::Alphanumeric;

/// Issued placeholders, copied from the store.
#[derive(Default)]
pub struct Placeholders {
    map: RwLock<HashMap<String, Arc<Vec<Placeholder>>>>,
    /// How many times a client was forgotten, changed under the map's write lock: a list built
    /// from what was cached before is not stored back over a `forget`.
    forgotten: AtomicU64,
}

fn random_id() -> String {
    rand::rng()
        .sample_iter(Alphanumeric)
        .take(24)
        .map(char::from)
        .collect()
}

impl Placeholders {
    pub(super) async fn get(
        &self,
        store: &dyn Store,
        client: &str,
        effective: &Effective,
    ) -> Result<Arc<Vec<Placeholder>>> {
        let issued =
            |list: &[Placeholder], slot: &kanata_policy::compile::ActiveSlot, field: &str| {
                list.iter().any(|p| p.slot == slot.key && p.field == field)
            };
        let epoch = self.forgotten.load(Ordering::Acquire);
        if let Some(list) = self.map.read().expect("lock").get(client)
            && effective
                .slots
                .iter()
                .all(|s| s.formats().iter().all(|(f, _)| issued(list, s, f)))
        {
            return Ok(list.clone());
        }
        let mut list: Vec<Placeholder> = self
            .map
            .read()
            .expect("lock")
            .get(client)
            .map(|l| l.as_ref().clone())
            .unwrap_or_default();
        for slot in &effective.slots {
            for (field, format) in slot.formats() {
                if issued(&list, slot, field) {
                    continue;
                }
                let key = PlaceholderKey {
                    client: client.to_string(),
                    slot: slot.key.clone(),
                    field: field.to_string(),
                };
                let mut attempts = 0;
                let value = loop {
                    let candidate = format.replacen("{id}", &random_id(), 1);
                    match store.placeholder_get_or_create(&key, &candidate).await {
                        Ok(v) => break v,
                        Err(kanata_store::Error::Duplicate) if attempts < 5 => attempts += 1,
                        Err(e) => return Err(e.into()),
                    }
                };
                list.push(Placeholder {
                    slot: slot.key.clone(),
                    field: field.to_string(),
                    value,
                });
            }
        }
        let list = Arc::new(list);
        let mut map = self.map.write().expect("lock");
        if self.forgotten.load(Ordering::Acquire) == epoch {
            map.insert(client.to_string(), list.clone());
        }
        Ok(list)
    }

    pub fn forget(&self, client: &str) {
        let mut map = self.map.write().expect("lock");
        map.remove(client);
        self.forgotten.fetch_add(1, Ordering::AcqRel);
    }
}
