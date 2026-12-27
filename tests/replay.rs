//! Characterizes replay: a correctly signed log whose events contradict the
//! state is refused with the same reason, plus the shared argument helpers.

use serde_json::{json, Value};
use tempfile::tempdir;
use weft::args::split_global;
use weft::client::Client;
use weft::console::run_io;
use weft::event::EventLog;
use weft::sign::Identity;
use weft::Kernel;

/// Open a kernel, append signed events behind its back, and return why the
/// next open refuses them.
fn refusal(events: &[(&str, Value)]) -> String {
    let dir = tempdir().unwrap();
    drop(Kernel::open(dir.path()).unwrap());
    let identity = Identity::load(&dir.path().join("identity.key")).unwrap();
    let mut log = EventLog::open(dir.path().join("events.jsonl")).unwrap();
    for (kind, payload) in events {
        log.append(kind, payload.clone(), 1, Some(&identity))
            .unwrap();
    }
    match Kernel::open(dir.path()) {
        Ok(_) => "accepted".into(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn replay_refuses_inconsistent_events() {
    let grant = json!({ "grant": {
        "id": "cap-1", "kind": "net.connect", "max": null, "remaining": null, "revoked": false
    }});
    let job = json!({ "job": { "id": "a", "command": ["true"] } });
    let model = json!({ "model": {
        "id": "m", "name": "m", "version": "1", "role": "scout", "status": "candidate",
        "artifactDigest": format!("sha256:{}", "0".repeat(64)),
        "cardDigest": format!("sha256:{}", "0".repeat(64)), "registeredSeq": 0, "updatedSeq": 0
    }});
    let cases: Vec<(Vec<(&str, Value)>, &str)> = vec![
        (vec![("nope", json!({}))], "unknown event kind nope"),
        (
            vec![("cap.granted", json!({}))],
            "cap.granted payload missing grant",
        ),
        (
            vec![("cap.revoked", json!({ "id": "x" }))],
            "revoke unknown grant x",
        ),
        (
            vec![("cap.consumed", json!({ "id": "x", "amount": 1.0 }))],
            "consume unknown grant x",
        ),
        (
            vec![
                ("cap.granted", grant.clone()),
                ("cap.consumed", json!({ "id": "cap-1", "amount": 1.0 })),
            ],
            "grant cap-1 has no budget",
        ),
        (
            vec![("job.enqueued", job.clone()), ("job.enqueued", job.clone())],
            "duplicate job a",
        ),
        (
            vec![(
                "job.started",
                json!({ "id": "x", "attempt": 1, "leases": [] }),
            )],
            "event names unknown job x",
        ),
        (
            vec![
                ("job.enqueued", job.clone()),
                (
                    "job.started",
                    json!({ "id": "a", "attempt": 1, "leases": [
                        { "grant_id": "x", "kind": "k", "amount": 1.0 }
                    ]}),
                ),
            ],
            "unknown lease grant x",
        ),
        (
            vec![("model.staged", json!({ "id": "x", "status": "shadow" }))],
            "stage unknown model x",
        ),
        (
            vec![("model.promoted", json!({ "id": "x", "role": "scout" }))],
            "promote unknown model x",
        ),
        (
            vec![
                ("model.registered", model.clone()),
                (
                    "model.promoted",
                    json!({ "id": "m", "role": "scout", "previous": "x" }),
                ),
            ],
            "promote previous pointer mismatch for role scout",
        ),
        (
            vec![(
                "model.rolled_back",
                json!({ "role": "scout", "from": "a", "to": "b" }),
            )],
            "rollback pointer mismatch for role scout",
        ),
        (
            vec![("model.demoted", json!({ "id": "x" }))],
            "demote unknown model x",
        ),
        (
            vec![("trace.recorded", json!({}))],
            "trace.recorded payload missing trace",
        ),
    ];
    for (events, reason) in cases {
        let got = refusal(&events);
        assert!(got.ends_with(reason), "expected {reason:?}, got {got:?}");
    }
}

#[test]
fn global_flags_accept_both_spellings() {
    let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (globals, rest) = split_global(args(&[
        "--dir=d",
        "--workspace",
        "w",
        "--socket=s",
        "job",
        "--dir",
    ]))
    .unwrap();
    assert_eq!(globals.dir, "d");
    assert_eq!(globals.workspace.unwrap(), std::path::Path::new("w"));
    assert_eq!(globals.socket.unwrap(), std::path::Path::new("s"));
    assert_eq!(rest, args(&["job", "--dir"]));
    for flag in ["--dir", "--workspace", "--socket"] {
        for bad in [flag.to_string(), format!("{flag}=")] {
            let error = split_global(vec![bad]).map(|_| ()).unwrap_err();
            assert!(error.to_string().ends_with(&format!("{flag} needs a path")));
        }
    }
}

#[test]
fn console_numbers_jobs_around_taken_ids_and_rejects_bad_hashes() {
    let dir = tempdir().unwrap();
    let mut client = Client::open_with_workspace(dir.path(), None, None).unwrap();
    let script = b"add --id job-2 -- true\nadd -- true\nadd -- true\ncas-get sha256:zz\n";
    let mut output = Vec::new();
    run_io(&mut client, &mut &script[..], &mut output, false).unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("\"job-1\"") && output.contains("\"job-3\""));
    assert!(output.contains("error: not a sha256 hash: sha256:zz"));
}

#[test]
fn console_refuses_an_option_without_a_usable_value() {
    let dir = tempdir().unwrap();
    let mut client = Client::open_with_workspace(dir.path(), None, None).unwrap();
    let script = b"grant --kind fs.read --scope\ngrant --kind fs.read --max lots\nrun-next --now soon\ncancel job-1 --reason\n";
    let mut output = Vec::new();
    run_io(&mut client, &mut &script[..], &mut output, false).unwrap();
    let output = String::from_utf8(output).unwrap();
    assert_eq!(output.matches("error: ").count(), 4, "{output}");
    let status = client.call("cap.list", json!({})).unwrap();
    assert!(!status.to_string().contains("fs.read"), "{status}");
}
