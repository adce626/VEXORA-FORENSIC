//! Shows that an unset `os_family` (NULL in the database) disables every
//! rule that is gated on an OS, so a scan whose `run_scan` never derived
//! `os_family` silently loses those findings.
//!
//! Reproduction for B1/B2: a process running from `/tmp` should match the
//! Linux-gated rule PS-010, but only when the case knows it is Linux.

use forensic_studio_lib::db::ProcRow;
use forensic_studio_lib::rules;

fn linux_proc() -> ProcRow {
    ProcRow {
        pid: 4242,
        ppid: 1,
        name: "evil".into(),
        path: Some("/tmp/evil".into()),
        cmd: Some("/tmp/evil".into()),
        created_utc: None,
        exited_utc: None,
        depth: 0,
        source_plugin: None,
        source_line: None,
    }
}

#[test]
fn os_gated_rule_fires_only_when_os_family_is_known() {
    let rules = rules::Rules {
        file: serde_json::from_str(rules::DEFAULT_RULES).unwrap(),
        path: std::path::PathBuf::from("rules.json"),
        warning: None,
    };
    let procs = vec![linux_proc()];

    // With os_family = None (as run_scan leaves it), the Linux-gated rule
    // PS-010 is filtered out and never produces a finding.
    let none = rules::evaluate(&rules, &procs, &[], &[], None);
    assert!(
        !none.findings.iter().any(|f| f.rule_id == "PS-010"),
        "PS-010 must not fire when os_family is None"
    );

    // With os_family = Some("linux"), the same process matches PS-010.
    let linux = rules::evaluate(&rules, &procs, &[], &[], Some("linux"));
    assert!(
        linux.findings.iter().any(|f| f.rule_id == "PS-010"),
        "PS-010 must fire when os_family is linux"
    );
}
