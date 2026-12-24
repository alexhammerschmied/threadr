use super::*;

const KEY: CacheKey<'static> = CacheKey {
    tenant: "a",
    user: "bc",
    agent: "c",
    scope: "d",
    connector: "e",
    query_version: "f",
    query: "g",
};

fn read(cache: &mut QueryCache, key: CacheKey<'_>, value: u8) -> Vec<u8> {
    cache
        .query(key, || Ok::<_, ()>(Some("1".into())), || Ok(vec![value]))
        .unwrap()
}

#[test]
fn default_and_policy_changes_retain_nothing() {
    let mut cache = QueryCache::default();
    for value in 0..2 {
        assert_eq!(read(&mut cache, KEY, value), [value]);
        assert!(cache.entries.is_empty() && cache.keys.is_none());
    }
    for policy in [Policy::Ephemeral, Policy::Extended] {
        assert!(cache.configure(policy));
        assert!(cache.entries.is_empty());
        assert_eq!(read(&mut cache, KEY, 1), [1]);
        assert_eq!(read(&mut cache, KEY, 2), [1]);
        cache.entries[0].created -= Duration::from_secs(60);
        let expected = if policy == Policy::Extended { 1 } else { 2 };
        assert_eq!(read(&mut cache, KEY, 2), [expected]);
        cache.entries[0].created -= Duration::from_secs(900);
        assert_eq!(read(&mut cache, KEY, 3), [3]);
    }
    assert!(cache.configure(Policy::ZeroRetention));
    assert!(cache.entries.is_empty() && cache.keys.is_none());
}

#[test]
fn legacy_respects_each_response_limit_but_not_fingerprint() {
    let mut cache = QueryCache::default();
    let short = Duration::from_secs(10);
    for policy in [Policy::Ephemeral, Policy::Extended] {
        for (ttl, fingerprint) in [(Duration::ZERO, MAX_TTL), (short, Duration::ZERO)] {
            let defaults = Ttls {
                fingerprint,
                ..Ttls::default()
            };
            for ttls in [
                Ttls {
                    metadata: ttl,
                    ..defaults
                },
                Ttls {
                    content: ttl,
                    ..defaults
                },
                Ttls {
                    search: ttl,
                    ..defaults
                },
                Ttls {
                    summary: ttl,
                    ..defaults
                },
            ] {
                assert!(cache.configure_with(policy, ttls));
                assert_eq!(read(&mut cache, KEY, 1), [1]);
                if ttl.is_zero() {
                    assert!(cache.entries.is_empty());
                } else {
                    assert_eq!(read(&mut cache, KEY, 2), [1]);
                    assert_eq!(cache.entries[0].ttl, short);
                    cache.entries[0].created -= short;
                }
                assert_eq!(read(&mut cache, KEY, 2), [2]);
            }
        }
    }
}

#[test]
fn every_dimension_isolated_and_live_checks_required() {
    let mut cache = QueryCache::default();
    assert!(cache.configure(Policy::Ephemeral));
    read(&mut cache, KEY, 0);
    for mut key in [KEY; 8].into_iter().enumerate() {
        match key.0 {
            0 => key.1.tenant = "x",
            1 => key.1.user = "x",
            2 => key.1.agent = "x",
            3 => key.1.scope = "x",
            4 => key.1.connector = "x",
            5 => key.1.query_version = "x",
            6 => key.1.query = "x",
            _ => {
                key.1.tenant = "ab";
                key.1.user = "c";
            }
        }
        let value = key.0 as u8 + 1;
        assert_eq!(read(&mut cache, key.1, value), [value]);
    }
    assert_eq!(cache.query(KEY, || Err(()), || panic!()), Err(()));
    for revision in [None, Some("2".into())] {
        let result = cache.query(KEY, || Ok::<_, ()>(revision), || Ok(vec![9]));
        assert_eq!(result, Ok(vec![9]));
    }
    assert_eq!(read(&mut cache, KEY, 1), [0]);
}

#[test]
fn authenticated_and_bound_to_key() {
    let mut cache = QueryCache::default();
    assert!(cache.configure(Policy::Extended));
    read(&mut cache, KEY, 1);
    let sealed = cache.entries[0].sealed.as_mut().unwrap();
    assert_eq!(sealed.bytes.len(), 17);
    sealed.bytes[0] ^= 1;
    assert_eq!(read(&mut cache, KEY, 2), [2]);
    let other = CacheKey { user: "y", ..KEY };
    read(&mut cache, other, 3);
    let entries = cache.entries.make_contiguous();
    let (a, b) = entries.split_at_mut(1);
    std::mem::swap(&mut a[0].sealed, &mut b[0].sealed);
    assert_eq!(read(&mut cache, KEY, 4), [4]);
    cache.clear();
    assert!(cache.entries.is_empty());
}

#[test]
fn typed_expiry_and_fingerprint_are_independent() {
    let mut cache = QueryCache::default();
    assert!(cache.configure(Policy::Ephemeral));
    let valid = || Ok::<_, ()>(Some("1".into()));
    assert_eq!(cache.fingerprint(KEY, valid), Ok(false));
    assert!(cache.entries[0].sealed.is_none());
    assert_eq!(cache.entries[0].ttl, Duration::from_secs(30 * 86400));
    for (kind, seconds, value) in [
        (DataKind::Search, 900, 1),
        (DataKind::Content, 3600, 2),
        (DataKind::Summary, 86400, 3),
        (DataKind::Metadata, 7 * 86400, 4),
    ] {
        let load = || Ok(vec![value]);
        assert_eq!(cache.query_typed(kind, KEY, valid, load), Ok(vec![value]));
        let entry = cache.entries.back_mut().unwrap();
        assert_eq!(entry.ttl, Duration::from_secs(seconds));
        entry.created -= Duration::from_secs(seconds - 10);
        let start = entry.created;
        let hit = cache.query_typed(kind, KEY, valid, || panic!());
        assert_eq!(hit, Ok(vec![value]));
        assert_eq!(cache.entries.back().unwrap().created, start);
        cache.entries.back_mut().unwrap().created -= Duration::from_secs(10);
        assert_eq!(cache.query_typed(kind, KEY, valid, || Err(())), Err(()));
    }
    assert_eq!(cache.entries.len(), 1);
    assert_eq!(cache.fingerprint(KEY, valid), Ok(true));
    cache.entries[0].created -= MAX_TTL;
    cache.purge_expired();
    assert!(cache.entries.is_empty());
    assert_eq!(cache.fingerprint(KEY, valid), Ok(false));
}

#[test]
fn custom_limits_require_consent_and_fail_closed() {
    let mut cache = QueryCache::default();
    let valid = || Ok::<_, ()>(Some("1".into()));
    let mut ttls = Ttls {
        fingerprint: Duration::ZERO,
        metadata: Duration::from_secs(10),
        content: MAX_TTL,
        search: Duration::ZERO,
        summary: Duration::from_secs(20),
    };
    assert!(!cache.configure_with(Policy::Ephemeral, ttls));
    assert!(cache.keys.is_none());
    assert!(cache.configure_with(Policy::Extended, ttls));
    assert_eq!(cache.fingerprint(KEY, valid), Ok(false));
    let load = || Ok(vec![1]);
    cache
        .query_typed(DataKind::Search, KEY, valid, load)
        .unwrap();
    assert!(cache.entries.is_empty());
    for (kind, ttl) in [
        (DataKind::Metadata, ttls.metadata),
        (DataKind::Content, MAX_TTL),
        (DataKind::Summary, ttls.summary),
    ] {
        cache.query_typed(kind, KEY, valid, load).unwrap();
        assert_eq!(cache.entries.back().unwrap().ttl, ttl);
    }
    assert_eq!(cache.entries.len(), 3);
    cache.entries[0].created -= ttls.metadata;
    cache.purge_expired();
    assert_eq!(cache.entries.len(), 2);
    ttls.content += Duration::from_nanos(1);
    assert!(!cache.configure_with(Policy::Extended, ttls));
    assert!(cache.entries.is_empty() && cache.keys.is_none());
}

#[test]
fn every_event_destroys_entries_and_keys_synchronously() {
    let mut cache = QueryCache::default();
    let valid = || Ok::<_, ()>(Some("1".into()));
    for event in [
        Invalidation::Revoke,
        Invalidation::Disconnect,
        Invalidation::ProviderDelete,
        Invalidation::ScopeChange,
    ] {
        assert!(cache.configure(Policy::Extended));
        assert_eq!(cache.fingerprint(KEY, valid), Ok(false));
        read(&mut cache, KEY, 1);
        let payload = b"synthetic-private-cache-probe";
        for kind in [
            DataKind::Metadata,
            DataKind::Content,
            DataKind::Search,
            DataKind::Summary,
        ] {
            let result = cache.query_typed(kind, KEY, valid, || Ok(payload.to_vec()));
            assert_eq!(result.unwrap(), payload);
            let sealed = cache.entries.back().unwrap().sealed.as_ref().unwrap();
            assert!(!sealed.bytes.windows(payload.len()).any(|w| w == payload));
        }
        assert_eq!(cache.entries.len(), 6);
        cache.invalidate(event);
        assert!(cache.entries.is_empty() && cache.keys.is_none());
        assert_eq!(read(&mut cache, KEY, 2), [2]);
        assert!(cache.entries.is_empty());
    }
}

#[test]
fn bounded_and_no_negative_cache() {
    let mut cache = QueryCache::default();
    assert!(cache.configure(Policy::Ephemeral));
    let valid = || Ok(Some("1".into()));
    assert_eq!(cache.query(KEY, valid, || Err(())), Err(()));
    cache
        .query(KEY, valid, || Ok(vec![0; MAX_BYTES + 1]))
        .unwrap();
    read(&mut cache, CacheKey { scope: "", ..KEY }, 1);
    assert!(cache.entries.is_empty());
    read(&mut cache, KEY, 1);
    for i in 0..LIMIT {
        let query = i.to_string();
        read(
            &mut cache,
            CacheKey {
                query: &query,
                ..KEY
            },
            1,
        );
    }
    assert_eq!(cache.entries.len(), LIMIT);
    assert_eq!(read(&mut cache, KEY, 2), [2]);
}
