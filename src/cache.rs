//! Optional local memoization of complete, authorized query responses.
//! See docs/query-cache.md for the trusted caller and freshness contract.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

const LIMIT: usize = 64;
const MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Policy {
    #[default]
    ZeroRetention,
    Ephemeral,
    Extended,
}

impl Policy {
    fn ttl(self) -> Duration {
        Duration::from_secs(match self {
            Self::ZeroRetention => 0,
            Self::Ephemeral => 60,
            Self::Extended => 900,
        })
    }
}

/// Supplied by trusted code, never by an agent. Include the current grant
/// generation in scope and all effective request parameters in query.
#[derive(Clone, Copy)]
pub struct CacheKey<'a> {
    pub tenant: &'a str,
    pub user: &'a str,
    pub agent: &'a str,
    pub scope: &'a str,
    pub connector: &'a str,
    pub query_version: &'a str,
    pub query: &'a str,
}

struct Entry {
    tag: [u8; 32],
    created: Instant,
    sealed: crypto::Sealed,
}

#[derive(Default)]
pub struct QueryCache {
    policy: Policy,
    keys: Option<crypto::Keys>,
    entries: VecDeque<Entry>,
}

impl QueryCache {
    /// A new policy always destroys the previous namespace, even on failure.
    /// Returns false if encryption could not be initialized (zero retention).
    pub fn configure(&mut self, policy: Policy) -> bool {
        *self = Self::default();
        if policy != Policy::ZeroRetention {
            let Some(keys) = crypto::Keys::new() else {
                return false;
            };
            self.keys = Some(keys);
            self.policy = policy;
        }
        true
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Expiry is absolute, not extended by hits. Also callable during idle time.
    pub fn purge_expired(&mut self) {
        let ttl = self.policy.ttl();
        self.entries.retain(|entry| entry.created.elapsed() < ttl);
    }

    /// `validate` must check current authorization and source freshness on
    /// every call. Err denies access; Ok(None) mandates an uncached read.
    /// `load` must return only complete results as Ok, never partials or cursors.
    pub fn query<E>(
        &mut self,
        key: CacheKey<'_>,
        validate: impl FnOnce() -> Result<Option<String>, E>,
        load: impl FnOnce() -> Result<Vec<u8>, E>,
    ) -> Result<Vec<u8>, E> {
        self.purge_expired();
        let Some(revision) = validate()? else {
            return load();
        };
        let Some(keys) = &self.keys else {
            return load();
        };
        let Some(tag) = keys.tag(&[
            key.tenant,
            key.user,
            key.agent,
            key.scope,
            key.connector,
            key.query_version,
            key.query,
            &revision,
        ]) else {
            return load();
        };
        if let Some(i) = self.entries.iter().position(|entry| entry.tag == tag) {
            let entry = &self.entries[i];
            if entry.created.elapsed() < self.policy.ttl()
                && let Some(bytes) = keys.open(&tag, &entry.sealed)
            {
                return Ok(bytes);
            }
            self.entries.remove(i);
        }
        let created = Instant::now();
        let bytes = load()?;
        if bytes.len() <= MAX_BYTES
            && created.elapsed() < self.policy.ttl()
            && let Some(sealed) = keys.seal(&tag, &bytes)
        {
            if self.entries.len() == LIMIT {
                self.entries.pop_front();
            }
            self.entries.push_back(Entry {
                tag,
                created,
                sealed,
            });
        }
        Ok(bytes)
    }
}

// Linux libsodium ABI 23. No plaintext fallback storage.
mod crypto {
    use std::ptr;

    #[link(name = "libsodium.so.23", kind = "dylib", modifiers = "+verbatim")]
    unsafe extern "C" {
        fn sodium_init() -> i32;
        fn sodium_memzero(p: *mut u8, len: usize);
        fn randombytes_buf(p: *mut u8, len: usize);
        fn crypto_auth(out: *mut u8, msg: *const u8, len: u64, key: *const u8) -> i32;
        fn crypto_aead_xchacha20poly1305_ietf_encrypt(
            out: *mut u8,
            written: *mut u64,
            msg: *const u8,
            len: u64,
            ad: *const u8,
            adlen: u64,
            secret: *const u8,
            nonce: *const u8,
            key: *const u8,
        ) -> i32;
        fn crypto_aead_xchacha20poly1305_ietf_decrypt(
            out: *mut u8,
            written: *mut u64,
            secret: *mut u8,
            msg: *const u8,
            len: u64,
            ad: *const u8,
            adlen: u64,
            nonce: *const u8,
            key: *const u8,
        ) -> i32;
    }

    pub(super) struct Keys(Box<[u8; 64]>);
    pub(super) struct Sealed {
        nonce: [u8; 24],
        pub(super) bytes: Vec<u8>,
    }

    impl Drop for Keys {
        fn drop(&mut self) {
            // SAFETY: exclusive access to the full live allocation.
            unsafe { sodium_memzero(self.0.as_mut_ptr(), self.0.len()) };
        }
    }

    impl Keys {
        pub fn new() -> Option<Self> {
            let mut keys = Box::new([0; 64]);
            // SAFETY: sodium_init is thread safe; fill exactly two 32-byte keys.
            unsafe {
                if sodium_init() < 0 {
                    return None;
                }
                randombytes_buf(keys.as_mut_ptr(), keys.len());
            }
            Some(Self(keys))
        }

        pub fn tag(&self, fields: &[&str]) -> Option<[u8; 32]> {
            let mut input = Vec::new();
            for field in fields {
                if field.trim().is_empty() || field.len() > super::MAX_BYTES {
                    return None;
                }
                input.extend_from_slice(&(field.len() as u32).to_be_bytes());
                input.extend_from_slice(field.as_bytes());
            }
            let mut tag = [0; 32];
            // SAFETY: crypto_auth uses 32-byte output and first 32 key bytes.
            let rc = unsafe {
                crypto_auth(
                    tag.as_mut_ptr(),
                    input.as_ptr(),
                    input.len() as u64,
                    self.0.as_ptr(),
                )
            };
            (rc == 0).then_some(tag)
        }

        pub fn seal(&self, tag: &[u8; 32], msg: &[u8]) -> Option<Sealed> {
            let mut nonce = [0; 24];
            let mut bytes = vec![0; msg.len() + 16];
            // SAFETY: bounded input, output includes 16-byte authenticator;
            // 24-byte public nonce, second 32-byte key, optional pointers null.
            let rc = unsafe {
                randombytes_buf(nonce.as_mut_ptr(), nonce.len());
                crypto_aead_xchacha20poly1305_ietf_encrypt(
                    bytes.as_mut_ptr(),
                    ptr::null_mut(),
                    msg.as_ptr(),
                    msg.len() as u64,
                    tag.as_ptr(),
                    32,
                    ptr::null(),
                    nonce.as_ptr(),
                    self.0[32..].as_ptr(),
                )
            };
            (rc == 0).then_some(Sealed { nonce, bytes })
        }

        pub fn open(&self, tag: &[u8; 32], sealed: &Sealed) -> Option<Vec<u8>> {
            let mut msg = vec![0; sealed.bytes.len().checked_sub(16)?];
            // SAFETY: same ABI sizes as seal; output excludes authenticator.
            let rc = unsafe {
                crypto_aead_xchacha20poly1305_ietf_decrypt(
                    msg.as_mut_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    sealed.bytes.as_ptr(),
                    sealed.bytes.len() as u64,
                    tag.as_ptr(),
                    32,
                    sealed.nonce.as_ptr(),
                    self.0[32..].as_ptr(),
                )
            };
            (rc == 0).then_some(msg)
        }
    }
}

#[cfg(test)]
mod tests;
