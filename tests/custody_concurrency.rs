use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

const VA: &str = env!("CARGO_BIN_EXE_va");

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("va-cli-concurrency-{tag}-{}", std::process::id()));
    if let Err(err) = std::fs::remove_dir_all(&dir) {
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn va_cmd(home: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(VA);
    cmd.arg("--data-root")
        .arg(home)
        .env_remove("VA_CUSTODY_TREE")
        .args(args);
    cmd
}

fn write_json(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
}

fn seed_store(home: &Path) {
    let out = va_cmd(home, &["init"]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let doc = json!({
        "agents": {
            "test-auto": {
                "id": "test-auto",
                "lane": "cli",
                "command": {
                    "program": "true",
                    "args": [],
                    "env": { "sanitized": { "inherit": [], "set": {} } }
                }
            }
        },
        "profiles": {
            "Test": { "agent": "test-auto", "name": "Test" }
        },
        "bindings": {
            "seed": "Test"
        }
    });
    write_json(&home.join("registry.json"), &doc);
    let out = va_cmd(home, &["seal"]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn concurrent_va_set_processes_preserve_all_bindings() {
    let home = temp_home("concurrent-proc-set");
    seed_store(&home);
    let frag = home.join("binding.json");
    std::fs::write(&frag, "\"Test\"").unwrap();

    let count = 8;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(count));
    let handles: Vec<_> = (0..count)
        .map(|i| {
            let home = home.clone();
            let frag = frag.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                let id = format!("b-{i}");
                let frag_str = frag.to_string_lossy().into_owned();
                barrier.wait();
                let out = va_cmd(&home, &["set", "binding", &id, "--file", &frag_str])
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "va set binding {id} failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    let out = va_cmd(&home, &["list", "bindings"]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let listed = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = listed.lines().collect();
    assert!(lines.contains(&"seed"), "missing seed in {lines:?}");
    for i in 0..count {
        let id = format!("b-{i}");
        assert!(
            lines.contains(&id.as_str()),
            "lost concurrent update {id}; got {lines:?}"
        );
    }
    std::fs::remove_dir_all(home).unwrap();
}

#[cfg(unix)]
#[test]
fn va_edit_uses_private_copy_and_survives_concurrent_reader() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = temp_home("edit-private");
    seed_store(&home);
    let record_path = home.join("editor-target.txt");
    let editor = home.join("editor.sh");
    let script = format!(
        "#!/bin/sh
set -eu
TARGET=\"$1\"
printf '%s' \"$TARGET\" > '{record}'
LIVE='{live}'
if [ \"$TARGET\" = \"$LIVE\" ]; then
  echo 'editor received live registry path' >&2
  exit 10
fi
MODE=$(stat -f '%Lp' \"$TARGET\" 2>/dev/null || stat -c '%a' \"$TARGET\")
if [ \"$MODE\" != '600' ]; then
  echo \"unexpected mode: $MODE\" >&2
  exit 11
fi
python3 -c '
import json, sys
p = sys.argv[1]
with open(p) as f: doc = json.load(f)
doc[\"bindings\"][\"edited\"] = \"Test\"
with open(p, \"w\") as f: json.dump(doc, f, indent=2)
' \"$TARGET\"
'{va}' --data-root '{home}' list bindings >/dev/null
",
        record = record_path.display(),
        live = home.join("registry.json").display(),
        va = VA,
        home = home.display(),
    );
    std::fs::write(&editor, script).unwrap();
    std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755)).unwrap();

    let out = va_cmd(&home, &["edit"])
        .env("EDITOR", &editor)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "va edit failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let edited_target = PathBuf::from(std::fs::read_to_string(&record_path).unwrap());
    assert!(
        !edited_target.exists(),
        "temp edit file leaked: {edited_target:?}"
    );

    let out = va_cmd(&home, &["list", "bindings"]).output().unwrap();
    let listed = String::from_utf8_lossy(&out.stdout);
    assert!(listed.lines().any(|l| l == "edited"), "got {listed:?}");
    let index = std::fs::read_to_string(home.join("snapshots/index.jsonl")).unwrap();
    assert!(
        !index.contains("integrity-violation"),
        "unexpected violation in index: {index}"
    );
    std::fs::remove_dir_all(home).unwrap();
}

#[cfg(unix)]
#[test]
fn va_edit_rejects_stale_edit_when_concurrent_set_commits() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = temp_home("edit-stale");
    seed_store(&home);
    let frag = home.join("concurrent.json");
    std::fs::write(&frag, "\"Test\"").unwrap();
    let editor = home.join("editor-race.sh");
    let script = format!(
        "#!/bin/sh
set -eu
TARGET=\"$1\"
'{va}' --data-root '{home}' set binding concurrent --file '{frag}' >/dev/null
python3 -c '
import json, sys
p = sys.argv[1]
with open(p) as f: doc = json.load(f)
doc[\"bindings\"][\"stale-edit\"] = \"Test\"
with open(p, \"w\") as f: json.dump(doc, f, indent=2)
' \"$TARGET\"
",
        va = VA,
        home = home.display(),
        frag = frag.display(),
    );
    std::fs::write(&editor, script).unwrap();
    std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755)).unwrap();

    let out = va_cmd(&home, &["edit"])
        .env("EDITOR", &editor)
        .output()
        .unwrap();
    assert!(!out.status.success(), "stale edit should be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("changed concurrently"),
        "unexpected stderr: {stderr}"
    );

    let out = va_cmd(&home, &["list", "bindings"]).output().unwrap();
    let listed = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = listed.lines().collect();
    assert!(lines.contains(&"concurrent"), "got {lines:?}");
    assert!(!lines.contains(&"stale-edit"), "got {lines:?}");
    std::fs::remove_dir_all(home).unwrap();
}
