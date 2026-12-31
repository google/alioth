// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::collections::HashMap;

/// Bounded LRU cache keyed by host cluster offset.
#[derive(Debug)]
pub(super) struct TableCache<V> {
    entries: HashMap<u64, (u64, V)>,
    capacity: usize,
    clock: u64,
}

impl<V> TableCache<V> {
    pub(super) fn new(capacity: usize) -> Self {
        assert!(capacity > 0);
        Self {
            entries: HashMap::with_capacity(capacity),
            capacity,
            clock: 0,
        }
    }

    fn tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    pub(super) fn get_mut(&mut self, key: u64) -> Option<&mut V> {
        let now = self.tick();
        let (stamp, val) = self.entries.get_mut(&key)?;
        *stamp = now;
        Some(val)
    }

    pub(super) fn insert(&mut self, key: u64, val: V) -> &mut V {
        if !self.entries.contains_key(&key)
            && self.entries.len() >= self.capacity
            && let Some(&lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (stamp, _))| *stamp)
                .map(|(k, _)| k)
        {
            self.entries.remove(&lru_key);
        }
        let now = self.tick();
        &mut self
            .entries
            .entry(key)
            .insert_entry((now, val))
            .into_mut()
            .1
    }

    pub(super) fn remove(&mut self, key: u64) {
        self.entries.remove(&key);
    }

    pub(super) fn get_or_load<E>(
        &mut self,
        key: u64,
        load: impl FnOnce() -> Result<V, E>,
    ) -> Result<&mut V, E> {
        if self.entries.contains_key(&key) {
            return Ok(self.get_mut(key).unwrap());
        }
        let val = load()?;
        Ok(self.insert(key, val))
    }
}
