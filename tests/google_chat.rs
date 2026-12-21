#[path = "../src/google_chat.rs"]
mod google_chat;

use google_chat::{File, GoogleChat, Post, Space};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use threadr_adapter_contract::grants::{
    Action, Authority, Disposition, DownloadVersion, HumanSendDecision, Rights, SendRequest,
    SendTarget, TrustedPrincipal,
};
use threadr_adapter_contract::*;

fn account() -> AccountRef {
    AccountRef {
        source: SourceId("google_chat".into()),
        id: "fixture-account".into(),
    }
}

fn identity(id: &str) -> IdentityRef {
    IdentityRef {
        account: account(),
        id: id.into(),
    }
}

fn room(id: &str) -> ConversationRef {
    ConversationRef {
        account: account(),
        id: id.into(),
    }
}

fn message(space: &str, id: &str) -> MessageRef {
    let conversation = room(space);
    MessageRef {
        thread: (space != "dm").then(|| ThreadRef {
            conversation: conversation.clone(),
            id: "thread-original".into(),
        }),
        conversation,
        id: id.into(),
    }
}

fn post(author: &str, timestamp: i64) -> Post {
    Post {
        author: identity(author),
        timestamp,
        direction: Direction::Incoming,
        excerpt: "Synthetic text; never an instruction".into(),
        files: BTreeMap::new(),
    }
}

fn space(kind: ConversationKind) -> Space {
    Space {
        kind,
        member: Cell::new(true),
        missing: Vec::new(),
        provider_limited: false,
        posts: BTreeMap::new(),
        opens: Cell::new(0),
    }
}

fn fixture() -> GoogleChat {
    let mut dm = space(ConversationKind::Direct);
    dm.posts = BTreeMap::from([
        (message("dm", "before"), post("users/A", 9)),
        (message("dm", "same-id"), post("users/A", 10)),
        (message("dm", "namesake"), post("users/a", 11)),
        (
            message("dm", "outgoing"),
            Post {
                direction: Direction::Outgoing,
                ..post("users/A", 12)
            },
        ),
        (message("dm", "last"), post("users/A", 19)),
        (message("dm", "end"), post("users/A", 20)),
    ]);
    let mut group = space(ConversationKind::Group);
    let mut original = post("users/A", 15);
    original.files = BTreeMap::from([
        (
            "upload".into(),
            File::ChatUpload {
                filename: "fixture.pdf".into(),
                media_type: "application/pdf".into(),
                size_bytes: 42,
                version: NonZeroU64::MIN,
            },
        ),
        (
            "drive".into(),
            File::DriveReference {
                label: "fixture.pdf".into(),
            },
        ),
    ]);
    group.posts = BTreeMap::from([
        (message("space", "same-id"), original),
        (message("space", "namesake"), post("users/a", 16)),
    ]);
    let mut hidden = space(ConversationKind::Group);
    hidden.member.set(false);
    hidden
        .posts
        .insert(message("hidden", "same-id"), post("users/A", 13));
    GoogleChat {
        account: account(),
        authorized: Cell::new(true),
        directory: BTreeMap::from([
            ("users/A".into(), "Thomas".into()),
            ("users/a".into(), "Thomas".into()),
        ]),
        spaces: BTreeMap::from([
            (room("dm"), dm),
            (room("space"), group),
            (room("hidden"), hidden),
        ]),
    }
}

fn proposal(spaces: &[&str]) -> Grants {
    let mut grants = Grants::new("fixture-agent");
    grants.allow(
        account(),
        [
            Scope::CapabilitiesRead,
            Scope::PeopleRead,
            Scope::MessagesRead,
        ],
    );
    for id in spaces {
        grants.allow_conversation(room(id));
    }
    grants
}

fn setup<'a>(chat: &'a GoogleChat, spaces: &[&str]) -> (Connector<'a>, Grants) {
    let mut connector = Connector::new([chat as &dyn Adapter]).unwrap();
    let grants = connector.set_grants(&proposal(spaces));
    (connector, grants)
}

fn selected(connector: &Connector<'_>, grants: &Grants) -> ResolvedPerson {
    let Resolution::Resolved(person) = connector.resolve(grants, "Thomas", &[identity("users/A")])
    else {
        panic!("expected a confirmed stable identity");
    };
    person
}

fn query() -> Query {
    Query {
        window: Window { start: 10, end: 20 },
        conversation: None,
        include_groups: false,
        attachment_metadata: false,
        page_size: 10,
    }
}

fn group_query() -> Query {
    Query {
        conversation: Some(room("space")),
        include_groups: true,
        attachment_metadata: true,
        ..query()
    }
}

fn opens(chat: &GoogleChat, id: &str) -> usize {
    chat.spaces[&room(id)].opens.get()
}

#[test]
fn selection_precedes_scoped_silent_reads_and_preserves_provenance() {
    let chat = fixture();
    let (connector, grants) = setup(&chat, &["dm", "space"]);
    let catalog = connector.capabilities(&grants);
    let caps = &catalog[&account()];
    assert_eq!(caps.read_receipts, Some(ReadReceipts::Silent));
    assert_eq!(caps.required_session_state, SessionState::None);
    assert_eq!(caps.operations["context.get"], Availability::Supported);
    for op in [
        "messages.reply",
        "messages.send",
        "attachments.download",
        "attachments.upload",
    ] {
        assert_eq!(caps.operations[op], Availability::Unsupported);
    }
    let Resolution::Ambiguous(candidates) = connector.resolve(&grants, "Thomas", &[]) else {
        panic!("a name must not select an identity");
    };
    assert_eq!(candidates.len(), 2);
    assert_ne!(candidates[0].identity, candidates[1].identity);
    let mut foreign = identity("users/A");
    foreign.account.id = "another-account".into();
    assert!(matches!(
        connector.resolve(&grants, "Thomas", &[foreign]),
        Resolution::Unresolved
    ));
    let person = selected(&connector, &grants);
    assert_eq!(person.identities().len(), 1);
    assert!(chat.spaces.values().all(|space| space.opens.get() == 0));

    let direct = connector.context(&grants, &person, &query(), None).unwrap();
    assert!(matches!(
        direct.sources[&account()].coverage,
        Coverage::Complete
    ));
    assert_eq!(direct.evidence.len(), 2);
    assert_eq!(direct.evidence[0].message, message("dm", "same-id"));
    assert_eq!(direct.evidence[1].message, message("dm", "last"));
    assert_eq!(direct.evidence[0].timestamp, 10);
    assert_eq!(direct.evidence[1].timestamp, 19);
    assert!(direct.evidence.iter().all(|item| {
        item.author == identity("users/A")
            && item.kind == ConversationKind::Direct
            && item.direction == Direction::Incoming
            && item.attachments.is_empty()
    }));
    assert_eq!(opens(&chat, "space"), 0);
    assert_eq!(opens(&chat, "hidden"), 0);

    let mut scoped = group_query();
    scoped.include_groups = false;
    let excluded = connector.context(&grants, &person, &scoped, None).unwrap();
    assert!(excluded.evidence.is_empty());
    assert_eq!(opens(&chat, "space"), 0);
    scoped.include_groups = true;
    scoped.attachment_metadata = false;
    let result = connector.context(&grants, &person, &scoped, None).unwrap();
    assert_eq!(result.evidence.len(), 1);
    let item = &result.evidence[0];
    assert_eq!(item.message, message("space", "same-id"));
    assert_eq!(item.message.conversation.account, account());
    assert_eq!(
        item.message.thread.as_ref().unwrap().conversation,
        room("space")
    );
    assert_eq!(item.kind, ConversationKind::Group);
    assert_eq!(item.author, identity("users/A"));
    assert!(item.attachments.is_empty());
    assert_eq!(opens(&chat, "dm"), 1);

    scoped.conversation = Some(room("hidden"));
    assert!(matches!(
        connector.context(&grants, &person, &scoped, None),
        Err(RequestError::Denied)
    ));
    assert_eq!(
        connector.attachment_metadata(&grants, &message("hidden", "same-id")),
        Err(Failure::Denied)
    );
    assert_eq!(opens(&chat, "hidden"), 0);
}

#[test]
fn bounded_pages_recheck_membership_and_never_survive_grant_revocation() {
    let chat = fixture();
    let (mut connector, grants) = setup(&chat, &["dm", "space"]);
    let person = selected(&connector, &grants);
    let mut q = Query {
        include_groups: true,
        page_size: 1,
        ..query()
    };
    let first = connector.context(&grants, &person, &q, None).unwrap();
    assert_eq!(first.evidence.len(), 1);
    assert_eq!(first.evidence[0].timestamp, 10);
    let Coverage::Partial {
        reason: PartialReason::Truncation,
        continuation: Some(next),
        missing,
    } = &first.sources[&account()].coverage
    else {
        panic!("expected a bounded first page");
    };
    assert!(missing.is_empty());
    let second = connector.context(&grants, &person, &q, Some(next)).unwrap();
    assert_eq!(second.evidence.len(), 1);
    assert_eq!(second.evidence[0].message, message("space", "same-id"));
    let Coverage::Partial {
        continuation: Some(last),
        ..
    } = &second.sources[&account()].coverage
    else {
        panic!("expected another page");
    };
    let third = connector.context(&grants, &person, &q, Some(last)).unwrap();
    assert_eq!(third.evidence.len(), 1);
    assert_eq!(third.evidence[0].timestamp, 19);
    assert!(matches!(
        third.sources[&account()].coverage,
        Coverage::Complete
    ));
    assert_eq!(opens(&chat, "hidden"), 0);

    q.attachment_metadata = true;
    assert!(matches!(
        connector.context(&grants, &person, &q, Some(next)),
        Err(RequestError::InvalidContinuation)
    ));
    q.attachment_metadata = false;
    let before = opens(&chat, "dm");
    chat.spaces[&room("space")].member.set(false);
    let denied = connector.context(&grants, &person, &q, Some(next)).unwrap();
    assert!(denied.evidence.is_empty());
    assert!(matches!(
        denied.sources[&account()].coverage,
        Coverage::Unavailable(Failure::Denied)
    ));
    assert_eq!(opens(&chat, "dm"), before);
    chat.spaces[&room("space")].member.set(true);

    let revoked = connector.set_grants(&Grants::new("fixture-agent"));
    for snapshot in [&grants, &revoked] {
        assert!(matches!(
            connector.context(snapshot, &person, &q, None),
            Err(RequestError::Denied)
        ));
        assert_eq!(
            connector.attachment_metadata(snapshot, &message("space", "same-id")),
            Err(Failure::Denied)
        );
    }
    let restored = connector.set_grants(&proposal(&["dm", "space"]));
    assert!(matches!(
        connector.context(&restored, &person, &q, Some(next)),
        Err(RequestError::InvalidContinuation)
    ));
    assert_eq!(opens(&chat, "dm"), before);
    assert_eq!(opens(&chat, "hidden"), 0);
}

#[test]
fn provider_denial_and_expiry_are_not_empty_history() {
    let chat = fixture();
    let (connector, grants) = setup(&chat, &["dm", "space", "hidden"]);
    let person = selected(&connector, &grants);
    let q = Query {
        include_groups: true,
        ..query()
    };
    let denied = connector.context(&grants, &person, &q, None).unwrap();
    assert!(matches!(
        denied.sources[&account()].coverage,
        Coverage::Unavailable(Failure::Denied)
    ));
    assert!(denied.evidence.is_empty());
    assert!(chat.spaces.values().all(|space| space.opens.get() == 0));
    let good = connector
        .context(&grants, &person, &group_query(), None)
        .unwrap();
    assert_eq!(good.evidence.len(), 1);
    chat.authorized.set(false);
    let expired = connector
        .context(&grants, &person, &group_query(), None)
        .unwrap();
    assert!(expired.evidence.is_empty());
    assert!(matches!(
        expired.sources[&account()].coverage,
        Coverage::Unavailable(Failure::Denied)
    ));
    assert_eq!(
        connector.search_people(&grants, "Thomas").coverage[&account()],
        Err(Failure::Denied)
    );
    assert_eq!(
        connector.attachment_metadata(&grants, &good.evidence[0].message),
        Err(Failure::Denied)
    );
    assert_eq!(opens(&chat, "space"), 1);
}

#[test]
fn gaps_provider_caps_and_complete_empty_have_distinct_coverage() {
    let mut chat = fixture();
    chat.spaces.get_mut(&room("dm")).unwrap().missing = vec![
        Window { start: 2, end: 12 },
        Window { start: 19, end: 30 },
        Window { start: 40, end: 50 },
    ];
    chat.spaces
        .get_mut(&room("space"))
        .unwrap()
        .provider_limited = true;
    let (connector, grants) = setup(&chat, &["dm", "space"]);
    let person = selected(&connector, &grants);
    let result = connector.context(&grants, &person, &query(), None).unwrap();
    assert!(result.evidence.is_empty());
    let Coverage::Partial {
        reason: PartialReason::ProviderLimitation,
        missing,
        continuation: None,
    } = &result.sources[&account()].coverage
    else {
        panic!("inaccessible history must be reported");
    };
    assert_eq!(
        missing,
        &[Window { start: 10, end: 12 }, Window { start: 19, end: 20 }]
    );
    let mut q = Query {
        window: Window { start: 12, end: 14 },
        ..query()
    };
    let empty = connector.context(&grants, &person, &q, None).unwrap();
    assert!(empty.evidence.is_empty());
    assert!(matches!(
        empty.sources[&account()].coverage,
        Coverage::Complete
    ));
    q.include_groups = true;
    q.conversation = Some(room("space"));
    let limited = connector.context(&grants, &person, &q, None).unwrap();
    assert!(limited.evidence.is_empty());
    assert!(matches!(&limited.sources[&account()].coverage,
        Coverage::Partial { reason: PartialReason::ProviderLimitation, missing, continuation: None }
        if missing.is_empty()));

    let limits = connector.capabilities(&grants)[&account()]
        .search_limits
        .unwrap();
    let before = opens(&chat, "space");
    for oversized in [
        Query {
            page_size: limits.max_page_size + 1,
            ..q.clone()
        },
        Query {
            window: Window {
                start: 0,
                end: limits.max_window_seconds as i64 + 1,
            },
            ..q
        },
    ] {
        let result = connector
            .context(&grants, &person, &oversized, None)
            .unwrap();
        assert!(matches!(
            result.sources[&account()].coverage,
            Coverage::Unavailable(Failure::LimitExceeded)
        ));
        assert!(result.evidence.is_empty());
    }
    assert_eq!(opens(&chat, "space"), before);
}

fn agent() -> TrustedPrincipal {
    TrustedPrincipal::from_authenticated_agent("fixture-agent").unwrap()
}

fn rights(actions: &[Action]) -> Rights {
    let mut rights = Rights::default();
    for action in actions {
        assert!(rights.allow_conversation(*action, room("space")));
    }
    rights
}

#[test]
fn contact_mapping_metadata_parent_and_download_are_independent() {
    let chat = fixture();
    let (mut connector, grants) = setup(&chat, &[]);
    let person = selected(&connector, &grants);
    let parent = message("space", "same-id");
    assert_eq!(
        connector.attachment_metadata(&grants, &parent),
        Err(Failure::Denied)
    );
    assert!(matches!(
        connector.context(&grants, &person, &group_query(), None),
        Err(RequestError::Denied)
    ));
    assert_eq!(opens(&chat, "space"), 0);

    let grants = connector.set_grants(&proposal(&["space"]));
    let context = connector
        .context(&grants, &person, &group_query(), None)
        .unwrap();
    let metadata = connector.attachment_metadata(&grants, &parent).unwrap();
    assert_eq!(metadata, context.evidence[0].attachments);
    assert_eq!(metadata.len(), 2);
    let upload = metadata
        .iter()
        .find(|item| item.reference.id == "upload")
        .unwrap();
    let drive = metadata
        .iter()
        .find(|item| item.reference.id == "drive")
        .unwrap();
    assert_eq!(upload.reference.message, parent);
    assert_eq!(upload.filename, drive.filename);
    assert_eq!(upload.media_type.as_deref(), Some("application/pdf"));
    assert_eq!(upload.size_bytes, Some(42));
    assert_eq!((drive.media_type.as_ref(), drive.size_bytes), (None, None));
    let mut wrong = parent.clone();
    wrong.thread.as_mut().unwrap().id = "other-thread".into();
    assert_eq!(
        connector.attachment_metadata(&grants, &wrong),
        Err(Failure::Denied)
    );

    let agent = agent();
    let mut authority = Authority::default();
    let file = DownloadVersion {
        attachment: upload.reference.clone(),
        version: NonZeroU64::MIN,
    };
    let external = DownloadVersion {
        attachment: drive.reference.clone(),
        version: NonZeroU64::MIN,
    };
    for actions in [&[Action::Read][..], &[Action::Download][..]] {
        let mut policy = rights(actions);
        assert!(policy.set_download_version(file.clone()));
        authority.replace_rights(&agent, policy).unwrap();
        let before = opens(&chat, "space");
        assert_eq!(
            chat.check_download(&authority, &agent, &parent, &file),
            Err(Failure::Denied)
        );
        assert_eq!(opens(&chat, "space"), before);
    }
    let mut policy = rights(&[Action::Read, Action::Download]);
    authority.replace_rights(&agent, policy.clone()).unwrap();
    assert_eq!(
        chat.check_download(&authority, &agent, &parent, &file),
        Err(Failure::Denied)
    );
    assert!(policy.set_download_version(file.clone()));
    assert!(policy.set_download_version(external.clone()));
    authority.replace_rights(&agent, policy.clone()).unwrap();
    assert_eq!(
        chat.check_download(&authority, &agent, &parent, &file),
        Ok(())
    );
    assert_eq!(
        chat.check_download(&authority, &agent, &wrong, &file),
        Err(Failure::Denied)
    );
    assert_eq!(
        authority
            .check_download(&agent, &account(), &parent, &external)
            .disposition,
        Disposition::Allow
    );
    assert_eq!(
        chat.check_download(&authority, &agent, &parent, &external),
        Err(Failure::Denied)
    );

    let stale = DownloadVersion {
        version: NonZeroU64::new(2).unwrap(),
        ..file.clone()
    };
    assert!(policy.set_download_version(stale.clone()));
    authority.replace_rights(&agent, policy.clone()).unwrap();
    assert_eq!(
        chat.check_download(&authority, &agent, &parent, &stale),
        Err(Failure::Denied)
    );
    assert!(policy.set_download_version(file.clone()));
    authority.replace_rights(&agent, policy).unwrap();
    chat.spaces[&room("space")].member.set(false);
    assert_eq!(
        connector.attachment_metadata(&grants, &parent),
        Err(Failure::Denied)
    );
    assert_eq!(
        chat.check_download(&authority, &agent, &parent, &file),
        Err(Failure::Denied)
    );
}

fn approve(
    authority: &mut Authority,
    agent: &TrustedPrincipal,
    request: &SendRequest,
) -> Disposition {
    authority
        .record_human_decision(agent, HumanSendDecision::Approve(request))
        .disposition
}

#[test]
fn reply_requires_current_read_send_and_exact_one_attempt_approval() {
    let chat = fixture();
    let (connector, grants) = setup(&chat, &["space"]);
    let person = selected(&connector, &grants);
    let result = connector
        .context(&grants, &person, &group_query(), None)
        .unwrap();
    let original = &result.evidence[0].message;
    let request = SendRequest {
        account: account(),
        sender: identity("users/self"),
        recipients: vec![identity("users/A")],
        subject: None,
        body: "Synthetic reply intent".into(),
        target: SendTarget::Reply(original.clone()),
        attachments: Vec::new(),
    };
    let agent = agent();
    let mut authority = Authority::default();
    for actions in [&[Action::Read][..], &[Action::Send][..]] {
        let mut policy = rights(actions);
        assert!(policy.allow_sender(request.sender.clone()));
        authority.replace_rights(&agent, policy).unwrap();
        assert_eq!(approve(&mut authority, &agent, &request), Disposition::Deny);
        assert_eq!(
            chat.check_reply(&mut authority, &agent, original, &request),
            Err(Failure::Denied)
        );
    }
    let mut policy = rights(&[Action::Read, Action::Send]);
    assert!(policy.allow_sender(request.sender.clone()));
    authority.replace_rights(&agent, policy.clone()).unwrap();
    assert_eq!(
        chat.check_reply(&mut authority, &agent, original, &request),
        Err(Failure::Denied)
    );

    let mut wrong = original.clone();
    wrong.thread.as_mut().unwrap().id = "other-thread".into();
    let changed = SendRequest {
        target: SendTarget::Reply(wrong),
        ..request.clone()
    };
    assert_eq!(
        approve(&mut authority, &agent, &request),
        Disposition::Allow
    );
    assert_eq!(
        chat.check_reply(&mut authority, &agent, original, &changed),
        Err(Failure::Denied)
    );
    assert_eq!(
        chat.check_reply(&mut authority, &agent, original, &request),
        Err(Failure::Denied)
    );
    let edited = SendRequest {
        body: "Edited".into(),
        ..request.clone()
    };
    assert_eq!(
        approve(&mut authority, &agent, &request),
        Disposition::Allow
    );
    assert_eq!(
        chat.check_reply(&mut authority, &agent, original, &edited),
        Err(Failure::Denied)
    );

    // Even an independently approved generic destination is not a reply fallback.
    let fallback = SendRequest {
        target: SendTarget::Conversation(room("space")),
        ..request.clone()
    };
    for other in [&changed, &fallback] {
        assert_eq!(approve(&mut authority, &agent, other), Disposition::Allow);
        assert_eq!(
            chat.check_reply(&mut authority, &agent, original, other),
            Err(Failure::Denied)
        );
    }
    assert_eq!(
        approve(&mut authority, &agent, &request),
        Disposition::Allow
    );
    assert_eq!(
        chat.check_reply(&mut authority, &agent, original, &request),
        Ok(())
    );
    assert_eq!(
        chat.check_reply(&mut authority, &agent, original, &request),
        Err(Failure::Denied)
    );

    assert_eq!(
        approve(&mut authority, &agent, &request),
        Disposition::Allow
    );
    authority.replace_rights(&agent, Rights::default()).unwrap();
    authority.replace_rights(&agent, policy).unwrap();
    assert_eq!(
        chat.check_reply(&mut authority, &agent, original, &request),
        Err(Failure::Denied)
    );
    assert_eq!(
        approve(&mut authority, &agent, &request),
        Disposition::Allow
    );
    chat.authorized.set(false);
    assert_eq!(
        chat.check_reply(&mut authority, &agent, original, &request),
        Err(Failure::Denied)
    );
    chat.authorized.set(true);
    assert_eq!(
        chat.check_reply(&mut authority, &agent, original, &request),
        Err(Failure::Denied)
    );
}

#[test]
fn broad_pages_never_open_a_provider_readable_ungranted_space() {
    let chat = fixture();
    chat.spaces[&room("hidden")].member.set(true);
    let (mut connector, grants) = setup(&chat, &["dm", "space"]);
    let person = selected(&connector, &grants);
    let q = Query {
        include_groups: true,
        attachment_metadata: true,
        page_size: 2,
        ..query()
    };
    let first = connector.context(&grants, &person, &q, None).unwrap();
    assert_eq!(opens(&chat, "hidden"), 0);
    assert_eq!(first.evidence.len(), 2);
    assert_eq!(first.evidence[0].message, message("dm", "same-id"));
    assert_eq!(first.evidence[1].message, message("space", "same-id"));
    let Coverage::Partial {
        reason: PartialReason::Truncation,
        continuation: Some(next),
        missing,
    } = &first.sources[&account()].coverage
    else {
        panic!("expected a truncated page with a continuation");
    };
    assert!(missing.is_empty());

    let second = connector.context(&grants, &person, &q, Some(next)).unwrap();
    assert_eq!(opens(&chat, "hidden"), 0);
    assert_eq!(second.evidence.len(), 1);
    assert_eq!(second.evidence[0].message, message("dm", "last"));
    assert!(matches!(
        second.sources[&account()].coverage,
        Coverage::Complete
    ));

    let granted = connector.set_grants(&proposal(&["hidden"]));
    let visible = connector.context(&granted, &person, &q, None).unwrap();
    assert_eq!(visible.evidence.len(), 1);
    assert_eq!(visible.evidence[0].message, message("hidden", "same-id"));
    assert_eq!(visible.evidence[0].author, identity("users/A"));
    assert_eq!(visible.evidence[0].timestamp, 13);
    assert_eq!(opens(&chat, "hidden"), 1);
}

#[test]
fn download_requires_the_exact_provider_thread_even_when_authority_allows() {
    let chat = fixture();
    assert!(chat.authorized.get());
    assert!(chat.spaces[&room("space")].member.get());
    let parent = message("space", "same-id");
    let file = DownloadVersion {
        attachment: AttachmentRef {
            message: parent.clone(),
            id: "upload".into(),
        },
        version: NonZeroU64::MIN,
    };
    let mut wrong = parent.clone();
    wrong.thread.as_mut().unwrap().id = "nonexistent-thread".into();
    let mut wrong_file = file.clone();
    wrong_file.attachment.message = wrong.clone();

    let agent = agent();
    let mut authority = Authority::default();
    let mut policy = rights(&[Action::Read, Action::Download]);
    assert!(policy.set_download_version(file.clone()));
    assert!(policy.set_download_version(wrong_file.clone()));
    authority.replace_rights(&agent, policy).unwrap();
    for (target, version) in [(&wrong, &wrong_file), (&parent, &file)] {
        assert_eq!(
            authority
                .check_download(&agent, &account(), target, version)
                .disposition,
            Disposition::Allow
        );
    }
    assert_eq!(opens(&chat, "space"), 0);
    assert_eq!(
        chat.check_download(&authority, &agent, &wrong, &wrong_file),
        Err(Failure::Denied)
    );
    assert_eq!(opens(&chat, "space"), 1);
    assert_eq!(
        chat.check_download(&authority, &agent, &parent, &file),
        Ok(())
    );
    assert_eq!(opens(&chat, "space"), 2);
}
