use super::{Channel, Demo, Term, authority, people, request, selected, session};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs};

const CHILD: &str = "THREADR_PERSISTENCE_CHILD";
const DONE: &str = "context evidence verified";

fn exercise(marker: &str) {
    let mut source = Demo::new("synthetic", Channel::Chat);
    source.excerpt = marker.into();
    let sources = [&source];
    let people = people(&sources);
    let rights = authority(&sources);
    let person = selected(&people, &sources);
    let session = session(&people, &rights, &sources);
    let query = request();
    for result in [
        session.get(Some(&person), &query, None),
        session.search(Some(&person), &query, Term::Text(marker.into()), None),
        session.timeline(Some(&person), &query, None),
    ] {
        let page = result.unwrap();
        assert_eq!(page.evidence.len(), 3);
        assert!(page.evidence.iter().all(|item| item.excerpt == marker));
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove isolated test tree");
    }
}

#[derive(Debug, PartialEq)]
enum Leak {
    Stdout,
    Stderr,
    Path,
    File(PathBuf),
}

fn contains(bytes: &[u8], marker: &[u8]) -> bool {
    bytes.windows(marker.len()).any(|part| part == marker)
}

// I/O errors and unexpected file types must never count as a detected leak.
fn check_tree(dir: &Path, marker: &[u8]) -> Result<(), Leak> {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        if contains(entry.file_name().as_encoded_bytes(), marker) {
            return Err(Leak::Path);
        }
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            check_tree(&entry.path(), marker)?;
        } else {
            assert!(kind.is_file(), "unexpected link or special file");
            if contains(&fs::read(entry.path()).unwrap(), marker) {
                return Err(Leak::File(entry.path()));
            }
        }
    }
    Ok(())
}

fn probe(mode: &str) -> Result<(), Leak> {
    let nonce = RandomState::new().hash_one(mode);
    let root = env::temp_dir().join(format!("threadr-{nonce:x}"));
    fs::create_dir(&root).unwrap();
    let _cleanup = Scratch(root.clone());
    let root = root.canonicalize().unwrap();
    let work = root.join("work");
    let home = root.join("home");
    let tmp = root.join("tmp");
    for dir in [&work, &home, &tmp] {
        fs::create_dir(dir).unwrap();
    }
    let marker = format!("synthetic-{:016x}", RandomState::new().hash_one(nonce));
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "persistence::clean", "--nocapture"])
        .env_clear()
        .env(CHILD, mode)
        .env("HOME", home)
        .env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .current_dir(work)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let bytes = marker.as_bytes();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "context child failed");
    assert!(
        contains(&output.stdout, DONE.as_bytes()),
        "child did not run"
    );
    if contains(&output.stdout, bytes) {
        return Err(Leak::Stdout);
    }
    if contains(&output.stderr, bytes) {
        return Err(Leak::Stderr);
    }
    check_tree(&root, bytes).map_err(|leak| match leak {
        Leak::File(path) => Leak::File(path.strip_prefix(&root).unwrap().to_owned()),
        other => other,
    })
}

#[test]
fn clean() {
    let Some(mode) = env::var_os(CHILD) else {
        assert!(probe("clean").is_ok(), "unexpected context residue");
        return;
    };
    let work = env::current_dir().unwrap();
    let root = work.parent().unwrap();
    assert_eq!(work, root.join("work"));
    assert_eq!(env::var_os("HOME").unwrap(), root.join("home"));
    assert_eq!(env::temp_dir(), root.join("tmp"));
    let marker = io::read_to_string(io::stdin()).unwrap();
    assert!(marker.starts_with("synthetic-") && marker.len() == 26);
    exercise(&marker);
    if mode == "leave-file" {
        let dir = env::temp_dir().join("nested");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("residue"), marker).unwrap();
    }
    println!("{DONE}");
}

#[test]
fn rejects_persisted_marker() {
    assert!(matches!(
        probe("leave-file"),
        Err(Leak::File(path)) if path == Path::new("tmp/nested/residue")
    ));
}
