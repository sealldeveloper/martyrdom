//! Explicitly opt-in validation against authorized Windows CTF hives.
//!
//! The test captures both worker and external-oracle values in memory, compares
//! them without formatting them into assertion failures, and never prints
//! recovered hashes or secrets.

use martyrdom_windows_account_secrets::{CollectingSink, InputMessage, ParseConfig, SecretRun};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, atomic::AtomicBool},
};

#[derive(Clone)]
struct OracleSamHash {
    lm: String,
    nt: String,
}

#[test]
#[ignore = "requires explicit authorized CTF corpus and secretsdump environment variables"]
fn recovered_sam_hashes_match_external_oracle_without_disclosure() {
    let secretsdump = required_path("MARTYRDOM_SECRETSDUMP");
    let corpus_specs = [
        ("MARTYRDOM_SECRET_SAMIAM_DIR", true),
        ("MARTYRDOM_SECRET_WIFIGHT_DIR", false),
    ];

    for (variable, backup_family) in corpus_specs {
        let directory = required_path(variable);
        let sam_name = if backup_family { "sam.bak" } else { "SAM" };
        let system_name = if backup_family {
            "system.bak"
        } else {
            "SYSTEM"
        };
        let security_name = if backup_family {
            "security.bak"
        } else {
            "SECURITY"
        };
        let sam = directory.join(sam_name);
        let system = directory.join(system_name);
        let security = directory.join(security_name);

        let mut companions = transaction_logs(&sam);
        companions.push(system.clone());
        companions.extend(transaction_logs(&system));
        if security.is_file() {
            companions.push(security.clone());
            companions.extend(transaction_logs(&security));
        }
        let worker = run_worker(&sam, companions, sam_name);
        assert!(
            worker.warnings.iter().all(|(_, warning)| {
                warning.code != "HIVE_PAIRING_ERROR"
                    && warning.code != "SAM_NT_HASH_DECRYPTION_FAILED"
            }),
            "worker emitted a pairing or NT-hash recovery warning"
        );

        let oracle = run_oracle(
            &secretsdump,
            &sam,
            &system,
            security.is_file().then_some(security.as_path()),
        );
        let mut recovered = BTreeMap::new();
        let mut account_states = 0_usize;
        for (_, artifact) in &worker.artifacts {
            if artifact.artifact_type != "os.account_credential"
                || artifact.attributes.get("credential_kind")
                    != Some(&Value::String("sam_password_hash".into()))
            {
                continue;
            }
            account_states += 1;
            let state = artifact
                .attributes
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if state != "recovered" && state != "recovered_partial" {
                continue;
            }
            let username = artifact
                .attributes
                .get("username")
                .and_then(Value::as_str)
                .expect("recovered account has username")
                .to_ascii_lowercase();
            let rid = artifact
                .attributes
                .get("rid")
                .and_then(Value::as_str)
                .and_then(|value| value.parse::<u32>().ok())
                .expect("recovered account has numeric RID");
            let nt = artifact
                .attributes
                .get("nt_hash")
                .and_then(Value::as_str)
                .expect("recovered account has NT hash")
                .to_owned();
            let lm = artifact
                .attributes
                .get("lm_hash")
                .and_then(Value::as_str)
                .map(str::to_owned);
            recovered.insert((username, rid), (lm, nt));
        }

        assert_eq!(
            account_states,
            oracle.len(),
            "SAM account count differs from oracle"
        );
        assert!(
            !recovered.is_empty(),
            "corpus yielded no recovered NT hashes"
        );
        for (identity, (lm, nt)) in &recovered {
            let expected = oracle
                .get(identity)
                .expect("recovered account absent from oracle");
            assert!(
                nt.eq_ignore_ascii_case(&expected.nt),
                "NT hash differs from oracle"
            );
            if let Some(lm) = lm {
                assert!(
                    lm.eq_ignore_ascii_case(&expected.lm),
                    "LM hash differs from oracle"
                );
            }
        }

        // Compare aggregate digests without ever formatting either secret set.
        let worker_digest = recovered_digest(
            recovered
                .iter()
                .map(|((username, rid), (lm, nt))| (username, *rid, lm.as_deref(), nt.as_str())),
        );
        let oracle_digest = recovered_digest(recovered.keys().map(|identity| {
            let expected = oracle.get(identity).expect("oracle identity disappeared");
            (
                &identity.0,
                identity.1,
                recovered
                    .get(identity)
                    .and_then(|(lm, _)| lm.as_deref())
                    .map(|_| expected.lm.as_str()),
                expected.nt.as_str(),
            )
        }));
        assert!(
            worker_digest == oracle_digest,
            "aggregate hash digest differs from oracle"
        );
    }
}

fn transaction_logs(hive: &Path) -> Vec<PathBuf> {
    let Some(name) = hive.file_name().and_then(|value| value.to_str()) else {
        return Vec::new();
    };
    [format!("{name}.LOG1"), format!("{name}.LOG2")]
        .into_iter()
        .filter_map(|candidate| {
            let path = hive.with_file_name(candidate);
            path.is_file().then_some(path)
        })
        .collect()
}

fn run_worker(sam: &Path, companions: Vec<PathBuf>, basename: &str) -> CollectingSink {
    let mut metadata = Map::new();
    metadata.insert("basename".into(), Value::String(basename.into()));
    let input = InputMessage {
        input_id: "authorized-ctf".into(),
        object_id: None,
        staged_path: sam.to_path_buf(),
        companions,
        metadata,
    };
    let mut run = SecretRun::new(ParseConfig::default(), Arc::new(AtomicBool::new(false)));
    run.ingest(input).expect("authorized CTF input accepted");
    let mut sink = CollectingSink::default();
    run.finish(&mut sink)
        .expect("authorized CTF processing completed");
    sink
}

fn run_oracle(
    secretsdump: &Path,
    sam: &Path,
    system: &Path,
    security: Option<&Path>,
) -> BTreeMap<(String, u32), OracleSamHash> {
    let mut command = Command::new(secretsdump);
    command.arg("-sam").arg(sam).arg("-system").arg(system);
    if let Some(security) = security {
        command.arg("-security").arg(security);
    }
    command.arg("LOCAL");
    let output = command.output().expect("external oracle started");
    assert!(output.status.success(), "external oracle failed");
    let stdout = String::from_utf8(output.stdout).expect("external oracle emitted UTF-8");
    let mut in_sam = false;
    let mut hashes = BTreeMap::new();
    for line in stdout.lines() {
        if line.contains("Dumping local SAM hashes") {
            in_sam = true;
            continue;
        }
        if line.contains("Dumping cached domain logon information")
            || line.contains("Dumping LSA Secrets")
        {
            in_sam = false;
        }
        if !in_sam || line.starts_with("[*]") {
            continue;
        }
        let fields = line.split(':').collect::<Vec<_>>();
        if fields.len() < 4
            || fields[2].len() != 32
            || fields[3].len() != 32
            || !fields[2].bytes().all(|byte| byte.is_ascii_hexdigit())
            || !fields[3].bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            continue;
        }
        let Ok(rid) = fields[1].parse::<u32>() else {
            continue;
        };
        hashes.insert(
            (fields[0].to_ascii_lowercase(), rid),
            OracleSamHash {
                lm: fields[2].to_owned(),
                nt: fields[3].to_owned(),
            },
        );
    }
    hashes
}

fn recovered_digest<'a>(
    records: impl Iterator<Item = (&'a String, u32, Option<&'a str>, &'a str)>,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    for (username, rid, lm, nt) in records {
        digest.update(username.as_bytes());
        digest.update([0]);
        digest.update(rid.to_le_bytes());
        digest.update([0]);
        if let Some(lm) = lm {
            digest.update(lm.as_bytes());
        }
        digest.update([0]);
        digest.update(nt.as_bytes());
        digest.update([b'\n']);
    }
    digest.finalize().into()
}

fn required_path(variable: &str) -> PathBuf {
    let value = std::env::var_os(variable)
        .unwrap_or_else(|| panic!("set {variable} to run this explicitly authorized ignored test"));
    let path = PathBuf::from(value);
    assert!(
        path.exists(),
        "configured authorized test path does not exist"
    );
    path
}
