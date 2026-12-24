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
    assert_eq!(cache.entries[0].sealed.bytes.len(), 17);
    cache.entries[0].sealed.bytes[0] ^= 1;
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
