#[cfg(target_os = "linux")]
#[test]
fn local_management_boundary() {
    let status = std::process::Command::new("python3")
        .args(["-I", "-B", "-S", "tests/local_boundary.py", "-v"])
        .status()
        .expect("Linux process tests require Python 3.11+");
    assert!(status.success());
}
