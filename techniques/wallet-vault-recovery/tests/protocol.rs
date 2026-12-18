use std::{
    fs,
    io::Write,
    os::unix::fs::symlink,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use martyrdom_wallet_vault_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    crypto::{
        base58_encode, build_synthetic_phantom_scrypt_vault_json,
        build_synthetic_webcrypto_vault_json, crypto_secretbox_seal, scrypt,
    },
    leveldb::{build_synthetic_ldb, build_synthetic_log},
    recover_input,
};
use serde_json::{Map, Value, json};
use tempfile::tempdir;
use zeroize::Zeroizing;

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-wallet-vault-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in messages {
            serde_json::to_writer(&mut *stdin, m).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "stderr: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (frames, stdout, stderr)
}

fn metamask_keyring_plaintext() -> (String, String, Vec<u8>) {
    let mnemonic =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let priv_key = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
    let payload = json!([
        {
            "type": "HD Key Tree",
            "data": {
                "mnemonic": mnemonic,
                "numberOfAccounts": 2,
                "hdPath": "m/44'/60'/0'/0"
            }
        },
        {
            "type": "Simple Key Pair",
            "data": [priv_key]
        }
    ]);
    (
        mnemonic.to_owned(),
        priv_key.to_owned(),
        serde_json::to_vec(&payload).unwrap(),
    )
}

fn metamask_full_state_json(vault_json: &Value) -> Value {
    json!({
        "KeyringController": {
            "vault": serde_json::to_string(vault_json).unwrap()
        },
        "PreferencesController": {
            "selectedAddress": "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            "identities": {
                "0x71C7656EC7ab88b098defB751B7401B5f6d8976F": {
                    "address": "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
                    "name": "Account 1"
                },
                "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23": {
                    "address": "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23",
                    "name": "Cold Reserve"
                }
            }
        },
        "NetworkController": {
            "networkConfigurations": {
                "net-arb": {
                    "chainId": "0xa4b1",
                    "nickname": "Arbitrum One",
                    "rpcUrl": "https://arb1.arbitrum.io/rpc",
                    "ticker": "ETH"
                }
            },
            "providerConfig": {
                "chainId": "0x1",
                "nickname": "Ethereum Mainnet",
                "rpcUrl": "https://mainnet.infura.io/v3/example",
                "ticker": "ETH"
            }
        },
        "AddressBookController": {
            "addressBook": {
                "0x1": {
                    "0x3f5CE5FBFe3E9af3971dD833D26bA9b5C936f0bE": {
                        "address": "0x3f5CE5FBFe3E9af3971dD833D26bA9b5C936f0bE",
                        "name": "Exchange Hot Wallet",
                        "memo": "Deposit destination",
                        "chainId": "0x1"
                    }
                }
            }
        },
        "PermissionController": {
            "subjects": {
                "https://app.uniswap.org": { "origin": "https://app.uniswap.org" },
                "https://app.aave.com": { "origin": "https://app.aave.com" }
            }
        },
        "TransactionController": {
            "transactions": [
                {
                    "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "chainId": "0x1",
                    "status": "confirmed",
                    "time": 1735689600000u64,
                    "txParams": {
                        "from": "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
                        "to": "0x3f5CE5FBFe3E9af3971dD833D26bA9b5C936f0bE",
                        "value": "0xde0b6b3a7640000"
                    }
                }
            ]
        }
    })
}

#[test]
fn metamask_16byte_iv_legacy_10k_and_custom_iterations_in_json() {
    let dir = tempdir().unwrap();
    let password = "MetaMask-Examiner-Passphrase-2026!";
    let (mnemonic, priv_key, pt) = metamask_keyring_plaintext();

    // 1. Legacy 10_000 iterations (omitted keyMetadata), 16-byte WebCrypto IV
    let vault_legacy =
        build_synthetic_webcrypto_vault_json(&pt, password, &[0x11; 32], &[0x22; 16], None);
    let legacy_path = dir.path().join("metamask-legacy.json");
    fs::write(
        &legacy_path,
        serde_json::to_vec(&metamask_full_state_json(&vault_legacy)).unwrap(),
    )
    .unwrap();

    // 2. Custom iterations (25_000) with explicit keyMetadata and 16-byte IV
    let vault_custom = build_synthetic_webcrypto_vault_json(
        &pt,
        password,
        &[0x33; 32],
        &[0x44; 16],
        Some(25_000),
    );
    let custom_path = dir.path().join("vault-custom.json");
    fs::write(
        &custom_path,
        serde_json::to_vec(&metamask_full_state_json(&vault_custom)).unwrap(),
    )
    .unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "mm-json-1",
            "config": {"walletPassword": password}
        }),
        json!({
            "type": "input",
            "input_id": "in-legacy",
            "staged_path": legacy_path,
            "metadata": {"source_path": "/triage/metamask-legacy.json"}
        }),
        json!({
            "type": "input",
            "input_id": "in-custom",
            "staged_path": custom_path,
            "metadata": {"source_path": "/triage/vault-custom.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(password));
    assert!(!stderr.contains(password));

    let ready = frames.iter().find(|f| f["type"] == "ready").unwrap();
    assert_eq!(ready["capabilities"]["persistent_key_material"], false);

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);

    for (idx, expected_iter) in [(0usize, 10_000u64), (1usize, 25_000u64)] {
        let a = &artifacts[idx]["artifact"];
        assert_eq!(a["type"], "crypto.wallet_vault");
        assert_eq!(a["category"], "credential-access");
        assert_eq!(a["sensitivity"], "secret");
        let attr = &a["attributes"];
        assert_eq!(attr["wallet_app"], "MetaMask");
        assert_eq!(attr["source_format"], "json");
        assert_eq!(attr["vault_present"], true);
        assert_eq!(attr["kdf"], "PBKDF2-HMAC-SHA256");
        assert_eq!(attr["kdf_iterations"], expected_iter);
        assert_eq!(attr["cipher"], "AES-256-GCM");
        assert_eq!(attr["iv_bytes"], 16);
        assert_eq!(attr["decryption_state"], "recovered");
        assert_eq!(attr["decryption_authenticated"], true);
        assert_eq!(attr["account_count"], 3);
        assert_eq!(attr["mnemonics"], json!([mnemonic]));
        assert_eq!(attr["private_keys"], json!([priv_key]));
        assert_eq!(attr["secret_fields"], json!(["mnemonics", "private_keys"]));
        assert_eq!(
            attr["hd_keyring_types"],
            json!(["HD Key Tree", "Simple Key Pair"])
        );

        // Non-secret metadata verified
        let addrs = attr["public_addresses"].as_array().unwrap();
        assert!(addrs.len() >= 3);
        assert!(!attr["networks"].as_array().unwrap().is_empty());
        assert_eq!(attr["contacts"].as_array().unwrap().len(), 1);
        assert_eq!(
            attr["connected_origins"],
            json!(["https://app.aave.com", "https://app.uniswap.org"])
        );
        assert_eq!(attr["transactions"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn metamask_leveldb_snappy_ldb_and_log_full_recovery() {
    let dir = tempdir().unwrap();
    let password = "LevelDB-Wallet-Password#99";
    let (mnemonic, priv_key, pt) = metamask_keyring_plaintext();

    // Put stale data in Snappy-compressed .ldb (seq 1) and fresh state+vault in .log (seq 10)
    let stale_state = json!({
        "PreferencesController": {
            "selectedAddress": "0x1111111111111111111111111111111111111111"
        }
    });
    let vault =
        build_synthetic_webcrypto_vault_json(&pt, password, &[0x55; 32], &[0x66; 16], Some(15_000));
    let fresh_state = metamask_full_state_json(&vault);

    let current_path = dir.path().join("CURRENT");
    let manifest_path = dir.path().join("MANIFEST-000001");
    let ldb_path = dir.path().join("000005.ldb");
    let log_path = dir.path().join("000007.log");

    fs::write(&current_path, b"MANIFEST-000001\n").unwrap();
    fs::write(&manifest_path, b"manifest-placeholder").unwrap();
    fs::write(
        &ldb_path,
        build_synthetic_ldb(
            &[(b"data", &serde_json::to_vec(&stale_state).unwrap(), 1)],
            true,
        ),
    )
    .unwrap();
    fs::write(
        &log_path,
        build_synthetic_log(10, &[(b"data", &serde_json::to_vec(&fresh_state).unwrap())]),
    )
    .unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "mm-ldb-1",
            "config": {"walletPassword": password}
        }),
        json!({
            "type": "input",
            "input_id": "in-ldb",
            "staged_path": current_path,
            "companions": [manifest_path, ldb_path, log_path],
            "metadata": {
                "source_path": "/Users/alice/Library/Application Support/Google/Chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/CURRENT"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(password));

    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    let a = &artifact["artifact"];
    assert_eq!(a["sensitivity"], "secret");
    assert_eq!(a["attributes"]["wallet_app"], "MetaMask");
    assert_eq!(
        a["attributes"]["extension_id"],
        "nkbihfbeogaeaoehlefnkodbefgpgknn"
    );
    assert_eq!(a["attributes"]["source_format"], "leveldb");
    assert_eq!(a["attributes"]["decryption_state"], "recovered");
    assert_eq!(a["attributes"]["decryption_authenticated"], true);
    assert_eq!(a["attributes"]["mnemonics"], json!([mnemonic]));
    assert_eq!(a["attributes"]["private_keys"], json!([priv_key]));
    assert_eq!(
        a["attributes"]["secret_fields"],
        json!(["mnemonics", "private_keys"])
    );
    assert_eq!(
        a["provenance"]["parser"],
        "org.martyrdom.crypto.wallet-vault-recovery"
    );
    assert_eq!(a["provenance"]["sha256"].as_str().unwrap().len(), 64);
}

#[test]
fn rabby_and_coinbase_12byte_iv_vault_recovery() {
    let dir = tempdir().unwrap();
    let password = "RabbyCoinbasePass!2026";
    let rabby_mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let rabby_pt = serde_json::to_vec(&json!([
        {
            "type": "HD Key Tree",
            "data": {
                "mnemonic": rabby_mnemonic,
                "numberOfAccounts": 1
            }
        }
    ]))
    .unwrap();
    let rabby_vault = build_synthetic_webcrypto_vault_json(
        &rabby_pt,
        password,
        &[0x71; 32],
        &[0x72; 16],
        None,
    );
    let rabby_ldb = dir.path().join("000010.ldb");
    fs::write(
        &rabby_ldb,
        build_synthetic_ldb(
            &[
                (
                    b"keyringState",
                    &serde_json::to_vec(&json!({
                        "booted": serde_json::to_string(&rabby_vault).unwrap()
                    }))
                    .unwrap(),
                    1,
                ),
                (
                    b"preference",
                    &serde_json::to_vec(&json!({
                        "currentAccount": {
                            "address": "0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1"
                        }
                    }))
                    .unwrap(),
                    2,
                ),
                (
                    b"contactBook",
                    &serde_json::to_vec(&json!({
                        "contacts": {
                            "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0": {
                                "address": "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0",
                                "name": "Treasury"
                            }
                        }
                    }))
                    .unwrap(),
                    3,
                ),
                (
                    b"permission",
                    &serde_json::to_vec(&json!({
                        "dumpCache": [
                            {"k": "https://defillama.com", "v": {"origin": "https://defillama.com"}}
                        ]
                    }))
                    .unwrap(),
                    4,
                ),
            ],
            true,
        ),
    )
    .unwrap();

    // Coinbase Wallet with 12-byte GCM IV
    let cb_mnemonic = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
    let cb_pt = serde_json::to_vec(&json!({
        "seedPhrase": cb_mnemonic,
        "numberOfAccounts": 2
    }))
    .unwrap();
    let cb_vault = build_synthetic_webcrypto_vault_json(
        &cb_pt,
        password,
        &[0x81; 32],
        &[0x82; 12],
        Some(12_000),
    );
    let cb_path = dir.path().join("coinbase-vault.json");
    fs::write(
        &cb_path,
        serde_json::to_vec(&json!({
            "vault": cb_vault,
            "selectedAddress": "0x22d491Bde2303f2f43325b2108D26f1eAbA1e32b",
            "connectedSites": ["https://wallet.coinbase.com"]
        }))
        .unwrap(),
    )
    .unwrap();

    let (frames, stdout, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "rc-1",
            "config": {"walletPassword": password}
        }),
        json!({
            "type": "input",
            "input_id": "in-rabby",
            "staged_path": rabby_ldb,
            "metadata": {
                "source_path": "/home/u/.config/google-chrome/Default/Local Extension Settings/acmacodkjbdgmoleebolmdjonilkdbch/000010.ldb"
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-coinbase",
            "staged_path": cb_path,
            "metadata": {
                "source_path": "/home/u/.config/google-chrome/Default/Local Extension Settings/hnfanknocfeofbddgcijnmhnfnkdnaad/coinbase-vault.json"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains(password));
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);

    let rabby = &artifacts[0]["artifact"];
    assert_eq!(rabby["attributes"]["wallet_app"], "Rabby");
    assert_eq!(
        rabby["attributes"]["extension_id"],
        "acmacodkjbdgmoleebolmdjonilkdbch"
    );
    assert_eq!(rabby["attributes"]["decryption_state"], "recovered");
    assert_eq!(rabby["attributes"]["mnemonics"], json!([rabby_mnemonic]));
    assert_eq!(rabby["attributes"]["secret_fields"], json!(["mnemonics"]));
    assert_eq!(
        rabby["attributes"]["connected_origins"],
        json!(["https://defillama.com"])
    );

    let cb = &artifacts[1]["artifact"];
    assert_eq!(cb["attributes"]["wallet_app"], "Coinbase Wallet");
    assert_eq!(
        cb["attributes"]["extension_id"],
        "hnfanknocfeofbddgcijnmhnfnkdnaad"
    );
    assert_eq!(cb["attributes"]["iv_bytes"], 12);
    assert_eq!(cb["attributes"]["decryption_state"], "recovered");
    assert_eq!(cb["attributes"]["mnemonics"], json!([cb_mnemonic]));
    assert_eq!(cb["attributes"]["secret_fields"], json!(["mnemonics"]));
    assert_eq!(cb["sensitivity"], "secret");
}

#[test]
fn phantom_scrypt_secretbox_and_two_layer_vault_and_unsupported_kdf_fail_closed() {
    let dir = tempdir().unwrap();
    let password = "Phantom-Solana-Passphrase!77";
    let sol_pubkey = base58_encode(&[0x5au8; 32]);
    let phantom_mnemonic =
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
    let phantom_pt = serde_json::to_vec(&json!({
        "mnemonic": phantom_mnemonic,
        "numberOfAccounts": 2
    }))
    .unwrap();

    // 1. Single-envelope Phantom vault (scrypt N=1024 r=8 p=1 + NaCl secretbox)
    let single_vault = build_synthetic_phantom_scrypt_vault_json(
        &phantom_pt,
        password,
        &[0x91; 16],
        &[0x92; 24],
        1024,
        8,
        1,
    );
    let single_path = dir.path().join("phantom-single.json");
    fs::write(
        &single_path,
        serde_json::to_vec(&json!({
            "vault": single_vault,
            "accounts": [{"publicKey": sol_pubkey}],
            "trustedApps": {"https://jup.ag": {"origin": "https://jup.ag"}}
        }))
        .unwrap(),
    )
    .unwrap();

    // 2. Two-layer Phantom LevelDB store (encryptionKey -> master_key -> .phantom-labs.vault.seed)
    let master_key = [0xabu8; 32];
    let mut kdf_key = Zeroizing::new([0u8; 32]);
    scrypt(password.as_bytes(), &[0xc1; 16], 1024, 8, 1, &mut *kdf_key, None).unwrap();
    let wrapped_key_box = crypto_secretbox_seal(&master_key, &[0xc2; 24], &kdf_key);
    let inner_seed_box = crypto_secretbox_seal(&phantom_pt, &[0xc3; 24], &master_key);

    let phantom_ldb = dir.path().join("000020.ldb");
    fs::write(
        &phantom_ldb,
        build_synthetic_ldb(
            &[
                (
                    b".phantom-labs.vault.encryptionKey",
                    &serde_json::to_vec(&json!({
                        "encryptedKey": {
                            "encrypted": BASE64_STANDARD.encode(&wrapped_key_box),
                            "nonce": BASE64_STANDARD.encode([0xc2u8; 24]),
                            "salt": BASE64_STANDARD.encode([0xc1u8; 16]),
                            "kdf": "scrypt",
                            "n": 1024,
                            "r": 8,
                            "p": 1
                        }
                    }))
                    .unwrap(),
                    1,
                ),
                (
                    b".phantom-labs.vault.seed",
                    &serde_json::to_vec(&json!({
                        "encrypted": BASE64_STANDARD.encode(&inner_seed_box),
                        "nonce": BASE64_STANDARD.encode([0xc3u8; 24])
                    }))
                    .unwrap(),
                    2,
                ),
                (
                    b".phantom-labs.vault.accounts",
                    &serde_json::to_vec(&json!([{"publicKey": sol_pubkey}])).unwrap(),
                    3,
                ),
            ],
            false,
        ),
    )
    .unwrap();

    // 3. Unsupported Phantom KDF (argon2id) fails closed cleanly
    let unsupported_path = dir.path().join("phantom-unsupported.json");
    fs::write(
        &unsupported_path,
        serde_json::to_vec(&json!({
            "encrypted": BASE64_STANDARD.encode([0u8; 32]),
            "nonce": BASE64_STANDARD.encode([1u8; 24]),
            "salt": BASE64_STANDARD.encode([2u8; 16]),
            "kdf": "argon2id",
            "accounts": [{"publicKey": sol_pubkey}]
        }))
        .unwrap(),
    )
    .unwrap();

    let (frames, stdout, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "ph-1",
            "config": {"walletPassword": password}
        }),
        json!({
            "type": "input",
            "input_id": "ph-single",
            "staged_path": single_path,
            "metadata": {"source_path": "/triage/phantom-single.json"}
        }),
        json!({
            "type": "input",
            "input_id": "ph-two-layer",
            "staged_path": phantom_ldb,
            "metadata": {
                "source_path": "/Users/bob/Library/Application Support/Google/Chrome/Default/Local Extension Settings/bfnaelmomeimhlpmgjnjophhpkkoljpa/000020.ldb"
            }
        }),
        json!({
            "type": "input",
            "input_id": "ph-unsupported",
            "staged_path": unsupported_path,
            "metadata": {"source_path": "/triage/phantom-unsupported.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains(password));
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);

    // Single-envelope Phantom
    let a0 = &artifacts[0]["artifact"];
    assert_eq!(a0["sensitivity"], "secret");
    assert_eq!(a0["attributes"]["wallet_app"], "Phantom");
    assert_eq!(a0["attributes"]["kdf"], "scrypt");
    assert_eq!(a0["attributes"]["cipher"], "XSalsa20-Poly1305");
    assert_eq!(a0["attributes"]["decryption_state"], "recovered");
    assert_eq!(a0["attributes"]["decryption_authenticated"], true);
    assert_eq!(a0["attributes"]["mnemonics"], json!([phantom_mnemonic]));
    assert_eq!(a0["attributes"]["public_addresses"], json!([sol_pubkey]));
    assert_eq!(a0["attributes"]["connected_origins"], json!(["https://jup.ag"]));

    // 2-layer Phantom LevelDB
    let a1 = &artifacts[1]["artifact"];
    assert_eq!(a1["sensitivity"], "secret");
    assert_eq!(a1["attributes"]["wallet_app"], "Phantom");
    assert_eq!(
        a1["attributes"]["extension_id"],
        "bfnaelmomeimhlpmgjnjophhpkkoljpa"
    );
    assert_eq!(a1["attributes"]["decryption_state"], "recovered");
    assert_eq!(a1["attributes"]["mnemonics"], json!([phantom_mnemonic]));

    // Unsupported KDF fails closed
    let a2 = &artifacts[2]["artifact"];
    assert_eq!(a2["sensitivity"], "private");
    assert_eq!(a2["attributes"]["decryption_state"], "decryption_failed");
    assert_eq!(a2["attributes"]["decryption_authenticated"], false);
    assert_eq!(a2["attributes"]["secret_fields"], json!([]));
    assert!(a2["attributes"].get("mnemonics").is_none());
    let warn = frames
        .iter()
        .find(|f| f["type"] == "warning" && f["input_id"] == "ph-unsupported")
        .unwrap();
    assert_eq!(warn["code"], "UNSUPPORTED_KDF");
}

#[test]
fn metadata_only_without_password_emits_secret_required() {
    let dir = tempdir().unwrap();
    let (mnemonic, priv_key, pt) = metamask_keyring_plaintext();
    let vault = build_synthetic_webcrypto_vault_json(
        &pt,
        "hidden-wallet-pw",
        &[0x12; 32],
        &[0x34; 16],
        Some(600_000),
    );
    let path = dir.path().join("metamask-locked.json");
    fs::write(
        &path,
        serde_json::to_vec(&metamask_full_state_json(&vault)).unwrap(),
    )
    .unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "locked-1",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-locked",
            "staged_path": path,
            "metadata": {"source_path": "/triage/metamask-locked.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(&mnemonic));
    assert!(!stdout.contains(&priv_key));

    let a = &frames.iter().find(|f| f["type"] == "artifact").unwrap()["artifact"];
    assert_eq!(a["sensitivity"], "private");
    assert_eq!(a["attributes"]["vault_present"], true);
    assert_eq!(a["attributes"]["kdf_iterations"], 600_000);
    assert_eq!(a["attributes"]["decryption_state"], "secret_required");
    assert_eq!(a["attributes"]["decryption_authenticated"], false);
    assert_eq!(a["attributes"]["secret_fields"], json!([]));
    assert!(a["attributes"].get("mnemonics").is_none());
    assert!(a["attributes"].get("private_keys").is_none());
    // Public metadata is still extracted!
    assert!(!a["attributes"]["public_addresses"].as_array().unwrap().is_empty());
    assert!(!a["attributes"]["networks"].as_array().unwrap().is_empty());
    assert!(!a["attributes"]["transactions"].as_array().unwrap().is_empty());
}

#[test]
fn wrong_password_and_tampered_gcm_tag_fail_authentication_with_no_secrets() {
    let dir = tempdir().unwrap();
    let right_pw = "Correct-Vault-Passphrase-2026!";
    let wrong_pw = "Wrong-Secret-Sentinel-999!";
    let (mnemonic, priv_key, pt) = metamask_keyring_plaintext();

    let good_vault = build_synthetic_webcrypto_vault_json(
        &pt,
        right_pw,
        &[0x15; 32],
        &[0x25; 16],
        Some(10_000),
    );
    let good_path = dir.path().join("vault-wrong-pw.json");
    fs::write(
        &good_path,
        serde_json::to_vec(&metamask_full_state_json(&good_vault)).unwrap(),
    )
    .unwrap();

    // Tamper the last byte of GCM authentication tag
    let mut tampered_vault = good_vault.clone();
    let mut ct = BASE64_STANDARD
        .decode(tampered_vault["data"].as_str().unwrap())
        .unwrap();
    let last = ct.len() - 1;
    ct[last] ^= 0xff;
    tampered_vault["data"] = json!(BASE64_STANDARD.encode(ct));
    let tampered_path = dir.path().join("vault-tampered.json");
    fs::write(
        &tampered_path,
        serde_json::to_vec(&metamask_full_state_json(&tampered_vault)).unwrap(),
    )
    .unwrap();

    // Test 1: wrong password
    let (frames1, stdout1, stderr1) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "bad-pw",
            "config": {"walletPassword": wrong_pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-wrong",
            "staged_path": good_path,
            "metadata": {"source_path": "/triage/vault-wrong-pw.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr1.is_empty());
    assert!(!stdout1.contains(wrong_pw));
    assert!(!stdout1.contains(&mnemonic));
    assert!(!stdout1.contains(&priv_key));
    let a1 = &frames1.iter().find(|f| f["type"] == "artifact").unwrap()["artifact"];
    assert_eq!(a1["sensitivity"], "private");
    assert_eq!(a1["attributes"]["decryption_state"], "decryption_failed");
    assert_eq!(a1["attributes"]["decryption_authenticated"], false);
    assert_eq!(a1["attributes"]["secret_fields"], json!([]));
    assert!(a1["attributes"].get("mnemonics").is_none());
    assert!(a1["attributes"].get("private_keys").is_none());
    assert!(!a1["attributes"]["public_addresses"].as_array().unwrap().is_empty());

    // Test 2: tampered GCM tag with the RIGHT password
    let (frames2, stdout2, stderr2) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "tamper",
            "config": {"walletPassword": right_pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-tampered",
            "staged_path": tampered_path,
            "metadata": {"source_path": "/triage/vault-tampered.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr2.is_empty());
    assert!(!stdout2.contains(right_pw));
    assert!(!stdout2.contains(&mnemonic));
    let a2 = &frames2.iter().find(|f| f["type"] == "artifact").unwrap()["artifact"];
    assert_eq!(a2["sensitivity"], "private");
    assert_eq!(a2["attributes"]["decryption_state"], "decryption_failed");
    assert_eq!(a2["attributes"]["decryption_authenticated"], false);
    assert!(a2["attributes"].get("mnemonics").is_none());
}

#[test]
fn dos_iteration_cap_rejected_immediately() {
    let dir = tempdir().unwrap();
    let dos_path = dir.path().join("vault-dos.json");
    fs::write(
        &dos_path,
        serde_json::to_vec(&json!({
            "KeyringController": {
                "vault": {
                    "data": BASE64_STANDARD.encode([0u8; 32]),
                    "iv": BASE64_STANDARD.encode([1u8; 16]),
                    "salt": BASE64_STANDARD.encode([2u8; 32]),
                    "keyMetadata": {
                        "algorithm": "PBKDF2",
                        "params": {
                            "iterations": 50_000_000u64
                        }
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let zero_path = dir.path().join("vault-zero-iter.json");
    fs::write(
        &zero_path,
        serde_json::to_vec(&json!({
            "data": BASE64_STANDARD.encode([0u8; 32]),
            "iv": BASE64_STANDARD.encode([1u8; 16]),
            "salt": BASE64_STANDARD.encode([2u8; 32]),
            "keyMetadata": {
                "algorithm": "PBKDF2",
                "params": { "iterations": 0 }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let (frames, stdout, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "dos-1",
            "config": {"walletPassword": "any-password"}
        }),
        json!({
            "type": "input",
            "input_id": "in-dos",
            "staged_path": dos_path,
            "metadata": {"source_path": "/triage/vault-dos.json"}
        }),
        json!({
            "type": "input",
            "input_id": "in-zero",
            "staged_path": zero_path,
            "metadata": {"source_path": "/triage/vault-zero-iter.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains("any-password"));
    let warnings: Vec<&Value> = frames.iter().filter(|f| f["type"] == "warning").collect();
    assert_eq!(warnings.len(), 2);
    assert_eq!(warnings[0]["code"], "KDF_ITERATION_LIMIT");
    assert_eq!(warnings[1]["code"], "KDF_ITERATION_LIMIT");

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);
    for a in artifacts {
        assert_eq!(a["artifact"]["sensitivity"], "private");
        assert_eq!(a["artifact"]["attributes"]["decryption_state"], "decryption_failed");
        assert_eq!(a["artifact"]["attributes"]["decryption_authenticated"], false);
    }
}

#[test]
fn symlinks_and_unsafe_companions_are_rejected() {
    let dir = tempdir().unwrap();
    let real_json = dir.path().join("real.json");
    fs::write(&real_json, b"{}").unwrap();
    let symlink_json = dir.path().join("vault.json");
    symlink(&real_json, &symlink_json).unwrap();

    // Symlink companion inside LevelDB group
    let current_path = dir.path().join("CURRENT");
    let manifest_path = dir.path().join("MANIFEST-000001");
    let real_ldb = dir.path().join("real.ldb");
    let symlink_ldb = dir.path().join("000005.ldb");
    fs::write(&current_path, b"MANIFEST-000001\n").unwrap();
    fs::write(&manifest_path, b"m").unwrap();
    fs::write(&real_ldb, build_synthetic_ldb(&[(b"a", b"{}", 1)], false)).unwrap();
    symlink(&real_ldb, &symlink_ldb).unwrap();

    // Unknown companion
    let extra = dir.path().join("evil.sh");
    fs::write(&extra, b"echo nope").unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "sec-1",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "sym-primary",
            "staged_path": symlink_json,
            "metadata": {"source_path": "/triage/vault.json"}
        }),
        json!({
            "type": "input",
            "input_id": "sym-companion",
            "staged_path": current_path,
            "companions": [manifest_path, symlink_ldb],
            "metadata": {"source_path": "/triage/CURRENT"}
        }),
        json!({
            "type": "input",
            "input_id": "unknown-companion",
            "staged_path": current_path,
            "companions": [manifest_path, real_ldb, extra],
            "metadata": {"source_path": "/triage/CURRENT"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let errors: Vec<&Value> = frames.iter().filter(|f| f["type"] == "error").collect();
    assert_eq!(errors.len(), 3);
    assert_eq!(errors[0]["input_id"], "sym-primary");
    assert_eq!(errors[0]["code"], "INPUT_LIMIT");
    assert_eq!(errors[1]["input_id"], "sym-companion");
    assert_eq!(errors[1]["code"], "UNSAFE_COMPANIONS");
    assert_eq!(errors[2]["input_id"], "unknown-companion");
    assert_eq!(errors[2]["code"], "UNSAFE_COMPANIONS");
}

#[test]
fn cancellation_and_protocol_error_handling_and_secret_non_reflection() {
    let dir = tempdir().unwrap();
    let json_path = dir.path().join("vault.json");
    fs::write(&json_path, b"{}").unwrap();

    // 1. Direct library pre-cancellation check
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let cfg = RecoveryConfig::from_json(&json!({})).unwrap();
    let input = InputMessage {
        input_id: "cancel-lib".into(),
        object_id: None,
        staged_path: json_path.clone(),
        companions: vec![],
        metadata: Map::new(),
    };
    let err = recover_input(&input, &cfg, cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");

    // 2. Protocol-level cancel + invalid protocol + invalid config secret non-reflection
    let sentinel = "ULTRA-SECRET-SENTINEL-DO-NOT-LEAK";
    let (frames, stdout, stderr) = run_worker(&[
        // Input before start -> PROTOCOL_ERROR
        json!({
            "type": "input",
            "input_id": "before-start",
            "staged_path": json_path
        }),
        // Wrong protocol -> PROTOCOL_ERROR
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v999",
            "run_id": "bad-proto",
            "config": {"walletPassword": sentinel}
        }),
        // Invalid config carrying secret sentinel -> INVALID_CONFIG without reflection
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "bad-cfg",
            "config": {"walletPassword": format!("{sentinel}\0bad")}
        }),
        // Valid start followed by cancel then input
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "cancel-run",
            "config": {}
        }),
        json!({"type": "cancel"}),
        json!({
            "type": "input",
            "input_id": "after-cancel",
            "staged_path": json_path
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(sentinel));
    assert!(!stderr.contains(sentinel));

    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "error" && f["input_id"] == "before-start" && f["code"] == "PROTOCOL_ERROR")
    );
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "INVALID_CONFIG")
    );
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "error" && f["input_id"] == "after-cancel" && f["code"] == "CANCELLED")
    );
    let complete = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "after-cancel")
        .unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);

    // Ensure AtomicBool ordering sanity
    let flag = AtomicBool::new(false);
    flag.store(true, Ordering::Relaxed);
    assert!(flag.load(Ordering::Relaxed));
}
