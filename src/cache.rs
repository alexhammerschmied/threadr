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

const DAY: u64 = 86_400;
const MAX_TTL: Duration = Duration::from_secs(30 * DAY);

#[derive(Clone, Copy)]
pub struct Ttls {
    pub fingerprint: Duration,
    pub metadata: Duration,
    pub content: Duration,
    pub search: Duration,
    pub summary: Duration,
}

impl Default for Ttls {
    fn default() -> Self {
        Self {
            fingerprint: MAX_TTL,
            metadata: Duration::from_secs(7 * DAY),
            content: Duration::from_secs(3600),
            search: Duration::from_secs(900),
            summary: Duration::from_secs(DAY),
        }
    }
}

#[derive(Clone, Copy)]
pub enum DataKind {
    Metadata,
    Content,
    Search,
    Summary,
}

impl Ttls {
    fn permits(self, requested: Self) -> bool {
        requested.fingerprint <= self.fingerprint
            && requested.metadata <= self.metadata
            && requested.content <= self.content
            && requested.search <= self.search
            && requested.summary <= self.summary
    }
}

#[derive(Clone, Copy)]
pub enum Invalidation {
    Revoke,
    Disconnect,
    ProviderDelete,
    ScopeChange,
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
    ttl: Duration,
    sealed: Option<crypto::Sealed>,
}

#[derive(Default)]
pub struct QueryCache {
    policy: Policy,
    ttls: Ttls,
    keys: Option<crypto::Keys>,
    entries: VecDeque<Entry>,
}

impl QueryCache {
    /// A new policy always destroys the previous namespace, even on failure.
    /// Returns false if encryption could not be initialized (zero retention).
    /// Extended alone does not increase typed TTLs; use configure_with for that.
    pub fn configure(&mut self, policy: Policy) -> bool {
        self.configure_with(policy, Ttls::default())
    }

    /// Extended is an explicit opt-in, not inferred from requested durations.
    pub fn configure_with(&mut self, policy: Policy, ttls: Ttls) -> bool {
        *self = Self::default();
        let limits = match policy {
            Policy::ZeroRetention => return true,
            Policy::Ephemeral => Ttls::default(),
            Policy::Extended => Ttls {
                fingerprint: MAX_TTL,
                metadata: MAX_TTL,
                content: MAX_TTL,
                search: MAX_TTL,
                summary: MAX_TTL,
            },
        };
        if !limits.permits(ttls) {
            return false;
        }
        let Some(keys) = crypto::Keys::new() else {
            return false;
        };
        self.ttls = ttls;
        self.keys = Some(keys);
        self.policy = policy;
        true
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Expiry is absolute, not extended by hits. Also callable during idle time.
    pub fn purge_expired(&mut self) {
        self.entries
            .retain(|entry| entry.created.elapsed() < entry.ttl);
    }

    /// Destroy the whole consent boundary, including keys, before returning.
    pub fn invalidate(&mut self, _event: Invalidation) {
        *self = Self::default();
    }

    fn insert(&mut self, entry: Entry) {
        if self.entries.len() == LIMIT {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    /// Record only a keyed tag. True means previously seen, never authorization.
    pub fn fingerprint<E>(
        &mut self,
        key: CacheKey<'_>,
        validate: impl FnOnce() -> Result<Option<String>, E>,
    ) -> Result<bool, E> {
        self.purge_expired();
        let Some(revision) = validate()? else {
            return Ok(false);
        };
        let ttl = self.ttls.fingerprint;
        let Some(tag) = self.tag(key, &revision, "fingerprint") else {
            return Ok(false);
        };
        self.purge_expired();
        if self.entries.iter().any(|entry| entry.tag == tag) {
            return Ok(true);
        }
        if !ttl.is_zero() {
            self.insert(Entry {
                tag,
                created: Instant::now(),
                ttl,
                sealed: None,
            });
        }
        Ok(false)
    }

    fn tag(&self, key: CacheKey<'_>, revision: &str, kind: &str) -> Option<[u8; 32]> {
        self.keys.as_ref()?.tag(&[
            kind,
            key.tenant,
            key.user,
            key.agent,
            key.scope,
            key.connector,
            key.query_version,
            key.query,
            revision,
        ])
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
        // Never silently extend retention for existing, unclassified callers.
        let cap = if self.policy == Policy::Extended {
            900
        } else {
            60
        };
        let ttl = Duration::from_secs(cap)
            .min(self.ttls.metadata)
            .min(self.ttls.content)
            .min(self.ttls.search)
            .min(self.ttls.summary);
        self.read(key, "legacy", ttl, validate, load)
    }

    /// Same live validation contract as query; trusted caller classifies bytes.
    pub fn query_typed<E>(
        &mut self,
        kind: DataKind,
        key: CacheKey<'_>,
        validate: impl FnOnce() -> Result<Option<String>, E>,
        load: impl FnOnce() -> Result<Vec<u8>, E>,
    ) -> Result<Vec<u8>, E> {
        let (domain, ttl) = match kind {
            DataKind::Metadata => ("metadata", self.ttls.metadata),
            DataKind::Content => ("content", self.ttls.content),
            DataKind::Search => ("search", self.ttls.search),
            DataKind::Summary => ("summary", self.ttls.summary),
        };
        self.read(key, domain, ttl, validate, load)
    }

    fn read<E>(
        &mut self,
        key: CacheKey<'_>,
        domain: &str,
        ttl: Duration,
        validate: impl FnOnce() -> Result<Option<String>, E>,
        load: impl FnOnce() -> Result<Vec<u8>, E>,
    ) -> Result<Vec<u8>, E> {
        self.purge_expired();
        let Some(revision) = validate()? else {
            return load();
        };
        if ttl.is_zero() {
            return load();
        }
        let Some(keys) = &self.keys else {
            return load();
        };
        let Some(tag) = self.tag(key, &revision, domain) else {
            return load();
        };
        if let Some(i) = self.entries.iter().position(|entry| entry.tag == tag) {
            let entry = &self.entries[i];
            if entry.created.elapsed() < entry.ttl
                && let Some(sealed) = &entry.sealed
                && let Some(bytes) = keys.open(&tag, sealed)
            {
                return Ok(bytes);
            }
            self.entries.remove(i);
        }
        let created = Instant::now();
        let bytes = load()?;
        if bytes.len() <= MAX_BYTES
            && created.elapsed() < ttl
            && let Some(sealed) = keys.seal(&tag, &bytes)
        {
            self.insert(Entry {
                tag,
                created,
                ttl,
                sealed: Some(sealed),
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

    impl Drop for Sealed {
        fn drop(&mut self) {
            // SAFETY: exclusive access to the complete ciphertext buffer.
            unsafe { sodium_memzero(self.bytes.as_mut_ptr(), self.bytes.len()) };
        }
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
            if fields
                .iter()
                .any(|f| f.trim().is_empty() || f.len() > super::MAX_BYTES)
            {
                return None;
            }
            // Allocate once so resizing cannot leave copies of the raw query.
            let mut input = Vec::with_capacity(fields.iter().map(|f| 4 + f.len()).sum());
            for field in fields {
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
            // SAFETY: input is exclusively owned and no longer needed.
            unsafe { sodium_memzero(input.as_mut_ptr(), input.len()) };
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
