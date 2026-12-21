//! Reports capability discovery for one fixed synthetic account.
//! The trusted process supervisor selects the fixture mode; it is not a credential.

use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use threadr_adapter_contract::{
    AccountRef, Adapter, Availability, Connector, Grants, ReadReceipts, RegistrationError, Scope,
    SessionState, SourceCapabilities, SourceId,
};

struct SyntheticAdapter {
    account: AccountRef,
}

impl Adapter for SyntheticAdapter {
    fn account(&self) -> &AccountRef {
        &self.account
    }

    fn capabilities(&self) -> SourceCapabilities {
        SourceCapabilities {
            contacts: false,
            message_windows: None,
            attachment_metadata: false,
            read_receipts: ReadReceipts::Unknown,
            required_session_state: SessionState::None,
        }
    }
}

enum FixtureMode {
    Allowed,
    Denied,
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Option<FixtureMode> {
    let command = args.next()?;
    let mode = args.next()?;
    if command.to_str()? != "capabilities" || args.next().is_some() {
        return None;
    }
    match mode.to_str()? {
        "allowed" => Some(FixtureMode::Allowed),
        "denied" => Some(FixtureMode::Denied),
        _ => None,
    }
}

fn fixture_availability(mode: FixtureMode) -> Result<Availability, RegistrationError> {
    let adapter = SyntheticAdapter {
        account: AccountRef {
            source: SourceId("threadr-synthetic".to_owned()),
            id: "fixture-account".to_owned(),
        },
    };
    let mut connector = Connector::new([&adapter as &dyn Adapter])?;
    let mut proposal = Grants::new("fixture-principal");
    if matches!(mode, FixtureMode::Allowed) {
        proposal.allow(adapter.account().clone(), [Scope::CapabilitiesRead]);
    }
    let snapshot = connector.set_grants(&proposal);
    Ok(connector.operation(&snapshot, adapter.account(), "capabilities.list"))
}

fn run(args: impl Iterator<Item = OsString>, mut output: impl Write) -> ExitCode {
    let Some(mode) = parse_args(args) else {
        return ExitCode::FAILURE;
    };
    let line: &[u8] = match fixture_availability(mode) {
        Ok(Availability::Supported) => b"available\n",
        Ok(Availability::Denied | Availability::Unsupported) => b"unavailable\n",
        Err(_) => return ExitCode::FAILURE,
    };
    if output.write_all(line).and_then(|()| output.flush()).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    run(env::args_os().skip(1), io::stdout().lock())
}

#[cfg(test)]
#[path = "../relay.rs"]
mod relay;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_supports_discovery_only_with_the_fixture_grant() {
        assert_eq!(
            fixture_availability(FixtureMode::Allowed),
            Ok(Availability::Supported),
        );
        assert_eq!(
            fixture_availability(FixtureMode::Denied),
            Ok(Availability::Denied),
        );
    }

    #[test]
    fn exact_commands_write_one_status_line() {
        for (mode, expected) in [
            ("allowed", b"available\n".as_slice()),
            ("denied", b"unavailable\n".as_slice()),
        ] {
            let args = ["capabilities", mode].into_iter().map(OsString::from);
            let mut stdout = Vec::new();
            assert_eq!(run(args, &mut stdout), ExitCode::SUCCESS, "{mode}");
            assert_eq!(stdout.as_slice(), expected, "{mode}");
        }
    }

    #[test]
    fn invalid_arguments_fail_without_stdout() {
        let invalid: &[&[&str]] = &[
            &[],
            &["capabilities"],
            &["allowed"],
            &["allowed", "capabilities"],
            &["capabilities.list", "allowed"],
            &["Capabilities", "allowed"],
            &["capabilities", "Allowed"],
            &["capabilities", "denied "],
            &["capabilities", ""],
            &["capabilities", "allowed", "extra"],
            &["capabilities", "denied", ""],
        ];
        for &args in invalid {
            let mut stdout = Vec::new();
            assert_eq!(
                run(args.iter().copied().map(OsString::from), &mut stdout),
                ExitCode::FAILURE,
                "{args:?}",
            );
            assert!(stdout.is_empty(), "{args:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_arguments_fail_without_stdout() {
        use std::os::unix::ffi::OsStringExt;

        let args = [
            OsString::from("capabilities"),
            OsString::from_vec(vec![0xff]),
        ];
        let mut stdout = Vec::new();
        assert_eq!(run(args.into_iter(), &mut stdout), ExitCode::FAILURE);
        assert!(stdout.is_empty());
    }
}
