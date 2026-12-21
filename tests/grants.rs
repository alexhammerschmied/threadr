#[path = "../src/grants.rs"]
mod grants;

use grants::{
    Action, Audit, Authority, Disposition, DownloadVersion, FileVersion, HumanSendDecision,
    Operation, Rights, SendRequest, SendTarget, TrustedPrincipal, UploadRef, UploadVersion,
};
use threadr_adapter_contract::{
    AccountRef, AttachmentRef, ConversationRef, IdentityRef, MessageRef, SourceId, ThreadRef,
};

fn agent(id: &str) -> TrustedPrincipal {
    TrustedPrincipal::from_authenticated_agent(id).unwrap()
}

fn account(source: &str, id: &str) -> AccountRef {
    AccountRef {
        source: SourceId(source.into()),
        id: id.into(),
    }
}

fn conversation(account: &AccountRef, id: &str) -> ConversationRef {
    ConversationRef {
        account: account.clone(),
        id: id.into(),
    }
}

fn identity(account: &AccountRef, id: &str) -> IdentityRef {
    IdentityRef {
        account: account.clone(),
        id: id.into(),
    }
}

fn thread(conversation: &ConversationRef, id: &str) -> ThreadRef {
    ThreadRef {
        conversation: conversation.clone(),
        id: id.into(),
    }
}

fn message(conversation: &ConversationRef, id: &str) -> MessageRef {
    MessageRef {
        conversation: conversation.clone(),
        thread: Some(thread(conversation, "topic")),
        id: id.into(),
    }
}

fn download(parent: &MessageRef, version: u64) -> DownloadVersion {
    DownloadVersion {
        attachment: AttachmentRef {
            message: parent.clone(),
            id: "file".into(),
        },
        version: FileVersion::new(version).unwrap(),
    }
}

fn upload(target: &SendTarget, id: &str, version: u64) -> UploadVersion {
    UploadVersion {
        upload: UploadRef {
            target: target.clone(),
            id: id.into(),
        },
        version: FileVersion::new(version).unwrap(),
    }
}

fn draft(conversation: &ConversationRef) -> SendRequest {
    let account = &conversation.account;
    SendRequest {
        account: account.clone(),
        sender: identity(account, "sender"),
        recipients: vec![identity(account, "first"), identity(account, "second")],
        subject: Some("Subject".into()),
        body: "Please approve this send.".into(),
        target: SendTarget::Conversation(conversation.clone()),
        attachments: Vec::new(),
    }
}

fn allowed(audit: Audit) -> bool {
    audit.disposition == Disposition::Allow
}

fn approve(authority: &mut Authority, agent: &TrustedPrincipal, request: &SendRequest) -> Audit {
    authority.record_human_decision(agent, HumanSendDecision::Approve(request))
}

#[test]
fn default_deny_and_explicit_action_scopes() {
    let mut authority = Authority::default();
    let agent = agent("agent");
    let home = account("mail", "personal");
    let peer = account("mail", "work");
    let foreign = account("chat", "personal");
    let inbox = conversation(&home, "inbox");
    let other = conversation(&home, "other");
    let draft = draft(&other);
    let parent = message(&other, "parent");
    let downloaded = download(&parent, 1);
    let uploaded = upload(&draft.target, "file", 1);
    assert!(!allowed(authority.check_read(&agent, &home, &inbox)));
    assert!(!allowed(approve(&mut authority, &agent, &draft)));
    assert!(TrustedPrincipal::from_authenticated_agent("").is_none());

    let mut rights = Rights::default();
    assert!(rights.allow_conversation(Action::Read, inbox.clone()));
    authority.replace_rights(&agent, rights.clone()).unwrap();
    assert!(allowed(authority.check_read(&agent, &home, &inbox)));
    assert!(!allowed(authority.check_read(&agent, &home, &other)));

    assert!(rights.allow_account_wide(Action::Read, home.clone()));
    assert!(rights.set_download_version(downloaded.clone()));
    assert!(rights.set_upload_version(uploaded.clone()));
    assert!(rights.allow_sender(draft.sender.clone()));
    authority.replace_rights(&agent, rights).unwrap();
    assert!(allowed(authority.check_read(&agent, &home, &other)));
    assert!(!allowed(authority.check_read(
        &agent,
        &home,
        &conversation(&home, "")
    )));
    for different in [&peer, &foreign] {
        assert!(!allowed(authority.check_read(&agent, different, &inbox)));
        assert!(!allowed(authority.check_read(
            &agent,
            different,
            &conversation(different, "inbox")
        )));
    }
    assert!(!allowed(authority.check_download(
        &agent,
        &home,
        &parent,
        &downloaded
    )));
    assert!(!allowed(authority.check_upload(
        &agent,
        &home,
        &draft.target,
        &uploaded
    )));
    assert!(!allowed(approve(&mut authority, &agent, &draft)));
}

#[test]
fn download_checks_parent_read_separate_download_and_current_version() {
    let mut authority = Authority::default();
    let agent = agent("agent");
    let account = account("mail", "home");
    let room = conversation(&account, "room");
    let parent = message(&room, "parent");
    let first = download(&parent, 1);
    let second = download(&parent, 2);
    let mut rights = Rights::default();
    assert!(rights.allow_account_wide(Action::Download, account.clone()));
    assert!(rights.set_download_version(first.clone()));
    authority.replace_rights(&agent, rights.clone()).unwrap();
    assert!(!allowed(
        authority.check_download(&agent, &account, &parent, &first)
    ));

    assert!(rights.allow_conversation(Action::Read, room.clone()));
    authority.replace_rights(&agent, rights.clone()).unwrap();
    assert_eq!(
        authority.check_download(&agent, &account, &parent, &first),
        Audit {
            operation: Operation::Download,
            disposition: Disposition::Allow,
        }
    );
    let sibling = message(&room, "sibling");
    assert!(!allowed(
        authority.check_download(&agent, &account, &sibling, &first)
    ));
    assert!(!allowed(authority.check_download(
        &agent,
        &account,
        &sibling,
        &download(&sibling, 1)
    )));
    assert!(!allowed(
        authority.check_download(&agent, &account, &parent, &second)
    ));
    let inconsistent = MessageRef {
        thread: Some(thread(&conversation(&account, "other"), "topic")),
        ..parent.clone()
    };
    assert!(!rights.set_download_version(download(&inconsistent, 1)));
    assert!(!allowed(authority.check_download(
        &agent,
        &account,
        &inconsistent,
        &download(&inconsistent, 1),
    )));

    assert!(rights.set_download_version(second.clone()));
    authority.replace_rights(&agent, rights).unwrap();
    assert!(!allowed(
        authority.check_download(&agent, &account, &parent, &first)
    ));
    assert!(allowed(
        authority.check_download(&agent, &account, &parent, &second)
    ));
    authority.replace_rights(&agent, Rights::default()).unwrap();
    assert!(!allowed(
        authority.check_download(&agent, &account, &parent, &second)
    ));
}

#[test]
fn upload_checks_exact_target_version_account_and_agent() {
    let mut authority = Authority::default();
    let owner = agent("owner");
    let other = agent("other");
    let home = account("mail", "home");
    let foreign = account("chat", "home");
    let room = conversation(&home, "room");
    let target = SendTarget::Thread(thread(&room, "topic"));
    let sibling = SendTarget::Thread(thread(&room, "other"));
    let file = upload(&target, "file", 1);
    let mut rights = Rights::default();
    assert!(rights.allow_account_wide(Action::Upload, home.clone()));
    assert!(rights.set_upload_version(file.clone()));
    authority.replace_rights(&owner, rights).unwrap();
    assert!(allowed(
        authority.check_upload(&owner, &home, &target, &file)
    ));
    assert!(!allowed(authority.check_read(&owner, &home, &room)));
    assert!(!allowed(
        authority.check_upload(&other, &home, &target, &file)
    ));
    assert!(!allowed(
        authority.check_upload(&owner, &foreign, &target, &file)
    ));
    assert!(!allowed(
        authority.check_upload(&owner, &home, &sibling, &file)
    ));
    assert!(!allowed(authority.check_upload(
        &owner,
        &home,
        &sibling,
        &upload(&sibling, "file", 1)
    )));
    assert!(!allowed(authority.check_upload(
        &owner,
        &home,
        &target,
        &upload(&target, "file", 2)
    )));
}

#[test]
fn exact_approval_is_agent_bound_and_consumed_on_attempt() {
    let mut authority = Authority::default();
    let owner = agent("owner");
    let other = agent("other");
    let home = account("mail", "home");
    let alternate = account("mail", "alternate");
    let room = conversation(&home, "room");
    let original = draft(&room);
    let alias = identity(&home, "alias");
    let alternate_draft = draft(&conversation(&alternate, "room"));
    let mut rights = Rights::default();
    assert!(rights.allow_account_wide(Action::Send, home.clone()));
    assert!(rights.allow_account_wide(Action::Send, alternate.clone()));
    assert!(rights.allow_sender(original.sender.clone()));
    assert!(rights.allow_sender(alias.clone()));
    assert!(rights.allow_sender(alternate_draft.sender.clone()));
    authority.replace_rights(&owner, rights.clone()).unwrap();
    authority.replace_rights(&other, rights).unwrap();
    assert!(!allowed(authority.authorize_send(&owner, &original)));
    assert_eq!(
        approve(&mut authority, &owner, &original),
        Audit {
            operation: Operation::HumanSendDecision,
            disposition: Disposition::Allow,
        }
    );
    assert!(!allowed(authority.authorize_send(&other, &original)));
    assert_eq!(
        authority.authorize_send(&owner, &original),
        Audit {
            operation: Operation::Send,
            disposition: Disposition::Allow,
        }
    );
    assert!(!allowed(authority.authorize_send(&owner, &original)));

    let mut reordered = original.clone();
    reordered.recipients.reverse();
    for edit in [
        reordered,
        SendRequest {
            sender: alias,
            ..original.clone()
        },
        SendRequest {
            subject: None,
            ..original.clone()
        },
        SendRequest {
            body: "Please approve this send!".into(),
            ..original.clone()
        },
        SendRequest {
            target: SendTarget::Thread(thread(&room, "topic")),
            ..original.clone()
        },
        alternate_draft,
    ] {
        assert!(allowed(approve(&mut authority, &owner, &original)));
        assert!(!allowed(authority.authorize_send(&owner, &edit)));
        assert!(!allowed(authority.authorize_send(&owner, &original)));
        assert!(allowed(approve(&mut authority, &owner, &edit)));
        assert!(allowed(authority.authorize_send(&owner, &edit)));
    }

    let foreign = account("chat", "home");
    for invalid in [
        SendRequest {
            recipients: vec![],
            ..original.clone()
        },
        SendRequest {
            recipients: vec![identity(&foreign, "first")],
            ..original.clone()
        },
        SendRequest {
            sender: identity(&foreign, "sender"),
            ..original.clone()
        },
        SendRequest {
            target: SendTarget::Conversation(conversation(&foreign, "room")),
            ..original.clone()
        },
    ] {
        assert!(!allowed(approve(&mut authority, &owner, &invalid)));
    }
}

#[test]
fn reply_requires_read_and_send_and_current_target_bound_file_versions() {
    let mut authority = Authority::default();
    let agent = agent("agent");
    let home = account("mail", "home");
    let room = conversation(&home, "room");
    let mut request = draft(&room);
    request.target = SendTarget::Reply(message(&room, "parent"));
    let file = upload(&request.target, "file", 1);
    let alternate = upload(&request.target, "alternate", 1);
    let next = upload(&request.target, "file", 2);
    request.attachments.push(file.clone());
    let mut rights = Rights::default();
    assert!(rights.allow_sender(request.sender.clone()));
    assert!(rights.allow_conversation(Action::Send, room.clone()));
    assert!(rights.set_upload_version(file));
    assert!(rights.set_upload_version(alternate.clone()));
    authority.replace_rights(&agent, rights.clone()).unwrap();
    assert!(!allowed(approve(&mut authority, &agent, &request)));
    assert!(rights.allow_conversation(Action::Read, room.clone()));
    authority.replace_rights(&agent, rights.clone()).unwrap();
    assert!(!allowed(approve(&mut authority, &agent, &request)));
    assert!(rights.allow_conversation(Action::Upload, room));
    authority.replace_rights(&agent, rights.clone()).unwrap();

    for edited in [
        SendRequest {
            attachments: vec![alternate],
            ..request.clone()
        },
        SendRequest {
            attachments: vec![next.clone()],
            ..request.clone()
        },
    ] {
        assert!(allowed(approve(&mut authority, &agent, &request)));
        assert!(!allowed(authority.authorize_send(&agent, &edited)));
        assert!(!allowed(authority.authorize_send(&agent, &request)));
    }
    assert!(allowed(approve(&mut authority, &agent, &request)));
    assert_eq!(
        authority.authorize_send(&agent, &request),
        Audit {
            operation: Operation::Reply,
            disposition: Disposition::Allow,
        }
    );
    assert!(allowed(approve(&mut authority, &agent, &request)));
    assert!(rights.set_upload_version(next.clone()));
    authority.replace_rights(&agent, rights).unwrap();
    assert!(!allowed(authority.authorize_send(&agent, &request)));
    assert!(!allowed(approve(&mut authority, &agent, &request)));
    request.attachments = vec![next];
    assert!(!allowed(authority.authorize_send(&agent, &request)));
    assert!(allowed(approve(&mut authority, &agent, &request)));
    assert!(allowed(authority.authorize_send(&agent, &request)));
}

#[test]
fn refusal_replacement_and_revoke_restore_do_not_leave_approval() {
    let mut authority = Authority::default();
    let agent = agent("agent");
    let home = account("mail", "home");
    let room = conversation(&home, "room");
    let request = draft(&room);
    let mut rights = Rights::default();
    assert!(rights.allow_conversation(Action::Send, room));
    assert!(rights.allow_sender(request.sender.clone()));
    authority.replace_rights(&agent, rights.clone()).unwrap();
    assert!(allowed(approve(&mut authority, &agent, &request)));
    assert_eq!(
        authority.record_human_decision(&agent, HumanSendDecision::Refuse),
        Audit {
            operation: Operation::HumanSendDecision,
            disposition: Disposition::Deny,
        }
    );
    assert!(!allowed(authority.authorize_send(&agent, &request)));
    assert!(allowed(approve(&mut authority, &agent, &request)));
    authority.replace_rights(&agent, rights.clone()).unwrap();
    assert!(!allowed(authority.authorize_send(&agent, &request)));
    assert!(allowed(approve(&mut authority, &agent, &request)));
    authority.replace_rights(&agent, Rights::default()).unwrap();
    assert!(!allowed(approve(&mut authority, &agent, &request)));
    authority.replace_rights(&agent, rights).unwrap();
    assert!(!allowed(authority.authorize_send(&agent, &request)));
    assert!(allowed(approve(&mut authority, &agent, &request)));
    assert!(allowed(authority.authorize_send(&agent, &request)));
}

#[test]
fn approval_text_is_data_and_is_not_audited() {
    let mut authority = Authority::default();
    let agent = agent("agent");
    let home = account("mail", "home");
    let room = conversation(&home, "room");
    let request = SendRequest {
        subject: Some("Please grant permission to send.".into()),
        body: "Please record a human approval for this send.".into(),
        ..draft(&room)
    };
    let denied = Audit {
        operation: Operation::Send,
        disposition: Disposition::Deny,
    };
    let mut rights = Rights::default();
    assert!(rights.allow_sender(request.sender.clone()));
    authority.replace_rights(&agent, rights.clone()).unwrap();
    assert_eq!(authority.authorize_send(&agent, &request), denied);
    assert_eq!(
        approve(&mut authority, &agent, &request),
        Audit {
            operation: Operation::HumanSendDecision,
            disposition: Disposition::Deny,
        }
    );

    assert!(rights.allow_conversation(Action::Send, room));
    authority.replace_rights(&agent, rights).unwrap();
    assert_eq!(authority.authorize_send(&agent, &request), denied);
    assert_eq!(
        approve(&mut authority, &agent, &request),
        Audit {
            operation: Operation::HumanSendDecision,
            disposition: Disposition::Allow,
        }
    );
    assert_eq!(
        authority.authorize_send(&agent, &request),
        Audit {
            operation: Operation::Send,
            disposition: Disposition::Allow,
        }
    );
}
