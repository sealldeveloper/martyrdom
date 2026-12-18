//! Offline bounded YAML parser for Kubernetes `~/.kube/config` files.

use crate::{
    Artifact, ArtifactSink, InputMessage, MAX_ENTRIES_PER_FILE, MAX_KUBE_BYTES, ParseStats,
    PluginError, RecoveryConfig, check, decode_text, make_provenance, read_bounded, sha256_hex,
};
use serde::Deserialize;
use serde_json::{Map, json};
use std::{
    collections::{HashMap, HashSet},
    sync::atomic::AtomicBool,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct KubeConfigDoc {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default, rename = "current-context")]
    current_context: Option<String>,
    #[serde(default)]
    clusters: Vec<NamedCluster>,
    #[serde(default)]
    contexts: Vec<NamedContext>,
    #[serde(default)]
    users: Vec<NamedUser>,
}

#[derive(Deserialize)]
struct NamedCluster {
    name: String,
    #[serde(default)]
    cluster: ClusterSpec,
}

#[derive(Default, Deserialize)]
struct ClusterSpec {
    #[serde(default)]
    server: Option<String>,
    #[serde(default, rename = "certificate-authority")]
    certificate_authority: Option<String>,
    #[serde(default, rename = "insecure-skip-tls-verify")]
    insecure_skip_tls_verify: Option<bool>,
}

#[derive(Deserialize)]
struct NamedContext {
    name: String,
    #[serde(default)]
    context: ContextSpec,
}

#[derive(Default, Deserialize)]
struct ContextSpec {
    #[serde(default)]
    cluster: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    namespace: Option<String>,
}

#[derive(Deserialize)]
struct NamedUser {
    name: String,
    #[serde(default)]
    user: UserSpec,
}

#[derive(Default, Deserialize)]
struct UserSpec {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default, rename = "client-certificate")]
    client_certificate: Option<String>,
    #[serde(default, rename = "client-certificate-data")]
    client_certificate_data: Option<String>,
    #[serde(default, rename = "client-key")]
    client_key: Option<String>,
    #[serde(default, rename = "client-key-data")]
    client_key_data: Option<String>,
    #[serde(default, rename = "auth-provider")]
    auth_provider: Option<AuthProviderSpec>,
    #[serde(default)]
    exec: Option<ExecSpec>,
}

#[derive(Default, Deserialize)]
struct AuthProviderSpec {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    config: HashMap<String, serde_yaml_ng::Value>,
}

#[derive(Default, Deserialize)]
struct ExecSpec {
    #[serde(default)]
    command: Option<String>,
}

pub fn recover_kubeconfig(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let limit = config.effective_file_limit(MAX_KUBE_BYTES);
    let raw = Zeroizing::new(read_bounded(&input.staged_path, limit)?);
    let bytes_read = raw.len() as u64;
    let sha256 = sha256_hex(&raw);

    let text = decode_text(&raw)?;
    let doc: KubeConfigDoc =
        serde_yaml_ng::from_str(&text).map_err(|_| PluginError::Malformed)?;

    let looks_valid = doc.kind.as_deref() == Some("Config")
        || doc.current_context.is_some()
        || !doc.clusters.is_empty()
        || !doc.contexts.is_empty()
        || !doc.users.is_empty();
    if !looks_valid {
        return Err(PluginError::Malformed);
    }

    if doc.clusters.len() > MAX_ENTRIES_PER_FILE
        || doc.contexts.len() > MAX_ENTRIES_PER_FILE
        || doc.users.len() > MAX_ENTRIES_PER_FILE
    {
        return Err(PluginError::EntryLimit);
    }

    let clusters_by_name: HashMap<&str, &ClusterSpec> = doc
        .clusters
        .iter()
        .map(|c| (c.name.as_str(), &c.cluster))
        .collect();

    let mut contexts_by_user: HashMap<&str, Vec<&NamedContext>> = HashMap::new();
    for ctx in &doc.contexts {
        if let Some(ref u) = ctx.context.user {
            contexts_by_user.entry(u.as_str()).or_default().push(ctx);
        }
    }

    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };
    let mut covered_contexts: HashSet<&str> = HashSet::new();
    let mut covered_clusters: HashSet<&str> = HashSet::new();

    for named_user in &doc.users {
        check(cancelled)?;
        if stats.artifacts as usize >= MAX_ENTRIES_PER_FILE {
            return Err(PluginError::EntryLimit);
        }

        let linked_contexts = contexts_by_user
            .get(named_user.name.as_str())
            .cloned()
            .unwrap_or_default();

        // Pick primary context (prefer current-context if among linked contexts).
        let primary_ctx = linked_contexts
            .iter()
            .copied()
            .find(|c| doc.current_context.as_deref() == Some(c.name.as_str()))
            .or_else(|| linked_contexts.first().copied());

        for ctx in &linked_contexts {
            covered_contexts.insert(ctx.name.as_str());
            if let Some(ref cname) = ctx.context.cluster {
                covered_clusters.insert(cname.as_str());
            }
        }

        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("kubernetes"));
        attrs.insert("credential_kind".into(), json!("kubeconfig_user"));
        attrs.insert("source_store".into(), json!("kubeconfig_yaml"));
        attrs.insert("user_name".into(), json!(named_user.name));
        if let Some(ref cc) = doc.current_context {
            attrs.insert("current_context".into(), json!(cc));
        }

        let is_current = linked_contexts
            .iter()
            .any(|c| doc.current_context.as_deref() == Some(c.name.as_str()));
        attrs.insert("is_current_context".into(), json!(is_current));

        if !linked_contexts.is_empty() {
            let names: Vec<&str> = linked_contexts.iter().map(|c| c.name.as_str()).collect();
            attrs.insert("contexts".into(), json!(names));
        }
        if let Some(ctx) = primary_ctx {
            attrs.insert("context_name".into(), json!(ctx.name));
            if let Some(ref ns) = ctx.context.namespace {
                attrs.insert("namespace".into(), json!(ns));
            }
            if let Some(ref cname) = ctx.context.cluster {
                attrs.insert("cluster_name".into(), json!(cname));
                if let Some(cspec) = clusters_by_name.get(cname.as_str()) {
                    if let Some(ref server) = cspec.server {
                        attrs.insert("server".into(), json!(server));
                    }
                    if let Some(ref ca) = cspec.certificate_authority {
                        attrs.insert("certificate_authority".into(), json!(ca));
                    }
                    if let Some(insecure) = cspec.insecure_skip_tls_verify {
                        attrs.insert("insecure_skip_tls_verify".into(), json!(insecure));
                    }
                }
            }
        }

        let u = &named_user.user;
        if let Some(ref username) = u.username {
            if !username.is_empty() {
                attrs.insert("username".into(), json!(username));
            }
        }
        if let Some(ref cc) = u.client_certificate {
            if !cc.is_empty() {
                attrs.insert("client_certificate".into(), json!(cc));
            }
        }
        if let Some(ref ccd) = u.client_certificate_data {
            if !ccd.is_empty() {
                attrs.insert("client_certificate_data".into(), json!(ccd));
            }
        }
        if let Some(ref ck) = u.client_key {
            if !ck.is_empty() {
                attrs.insert("client_key".into(), json!(ck));
            }
        }
        if let Some(ref exec) = u.exec {
            if let Some(ref cmd) = exec.command {
                if !cmd.is_empty() {
                    attrs.insert("exec_command".into(), json!(cmd));
                }
            }
        }

        let mut secret_fields: Vec<&'static str> = Vec::new();
        if let Some(ref tok) = u.token {
            if !tok.is_empty() {
                let z = Zeroizing::new(tok.clone());
                attrs.insert("token".into(), json!(z.as_str()));
                secret_fields.push("token");
            }
        }
        if let Some(ref pw) = u.password {
            if !pw.is_empty() {
                let z = Zeroizing::new(pw.clone());
                attrs.insert("password".into(), json!(z.as_str()));
                secret_fields.push("password");
            }
        }
        if let Some(ref ckd) = u.client_key_data {
            if !ckd.is_empty() {
                let z = Zeroizing::new(ckd.clone());
                attrs.insert("client_key_data".into(), json!(z.as_str()));
                secret_fields.push("client_key_data");
            }
        }
        if let Some(ref ap) = u.auth_provider {
            if let Some(ref name) = ap.name {
                attrs.insert("auth_provider_name".into(), json!(name));
            }
            for (yaml_key, attr_key) in [
                ("id-token", "auth_provider_id_token"),
                ("refresh-token", "auth_provider_refresh_token"),
                ("access-token", "auth_provider_access_token"),
                ("client-secret", "auth_provider_client_secret"),
            ] {
                if let Some(val) = ap.config.get(yaml_key).and_then(serde_yaml_ng::Value::as_str) {
                    if !val.is_empty() {
                        let z = Zeroizing::new(val.to_owned());
                        attrs.insert(attr_key.into(), json!(z.as_str()));
                        secret_fields.push(attr_key);
                    }
                }
            }
        }

        let sensitivity = if secret_fields.is_empty() {
            attrs.insert("decryption_state".into(), json!("no_password"));
            "private"
        } else {
            attrs.insert("decryption_state".into(), json!("plaintext"));
            attrs.insert("secret_fields".into(), json!(secret_fields));
            stats.recovered += 1;
            "secret"
        };
        attrs.insert("decryption_authenticated".into(), json!(false));

        sink.artifact(Artifact {
            artifact_type: "app.credential".into(),
            category: "credential-access".into(),
            timestamp: None,
            attributes: attrs,
            provenance: make_provenance(
                source,
                &input.input_id,
                "offline Kubernetes kubeconfig YAML recovery",
                &sha256,
            ),
            sensitivity: sensitivity.into(),
        })?;
        stats.artifacts += 1;
    }

    // Emit any contexts that did not correspond to a user entry.
    for ctx in &doc.contexts {
        check(cancelled)?;
        if covered_contexts.contains(ctx.name.as_str()) {
            continue;
        }
        if stats.artifacts as usize >= MAX_ENTRIES_PER_FILE {
            return Err(PluginError::EntryLimit);
        }
        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("kubernetes"));
        attrs.insert("credential_kind".into(), json!("kubeconfig_context"));
        attrs.insert("source_store".into(), json!("kubeconfig_yaml"));
        attrs.insert("decryption_state".into(), json!("no_password"));
        attrs.insert("decryption_authenticated".into(), json!(false));
        attrs.insert("context_name".into(), json!(ctx.name));
        if let Some(ref cc) = doc.current_context {
            attrs.insert("current_context".into(), json!(cc));
        }
        attrs.insert(
            "is_current_context".into(),
            json!(doc.current_context.as_deref() == Some(ctx.name.as_str())),
        );
        if let Some(ref ns) = ctx.context.namespace {
            attrs.insert("namespace".into(), json!(ns));
        }
        if let Some(ref uname) = ctx.context.user {
            attrs.insert("user_name".into(), json!(uname));
        }
        if let Some(ref cname) = ctx.context.cluster {
            covered_clusters.insert(cname.as_str());
            attrs.insert("cluster_name".into(), json!(cname));
            if let Some(cspec) = clusters_by_name.get(cname.as_str()) {
                if let Some(ref server) = cspec.server {
                    attrs.insert("server".into(), json!(server));
                }
            }
        }
        sink.artifact(Artifact {
            artifact_type: "app.credential".into(),
            category: "credential-access".into(),
            timestamp: None,
            attributes: attrs,
            provenance: make_provenance(
                source,
                &input.input_id,
                "offline Kubernetes kubeconfig YAML recovery",
                &sha256,
            ),
            sensitivity: "private".into(),
        })?;
        stats.artifacts += 1;
    }

    // Emit any clusters not already attached to a user or context.
    for cluster in &doc.clusters {
        check(cancelled)?;
        if covered_clusters.contains(cluster.name.as_str()) {
            continue;
        }
        if stats.artifacts as usize >= MAX_ENTRIES_PER_FILE {
            return Err(PluginError::EntryLimit);
        }
        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("kubernetes"));
        attrs.insert("credential_kind".into(), json!("kubeconfig_cluster"));
        attrs.insert("source_store".into(), json!("kubeconfig_yaml"));
        attrs.insert("decryption_state".into(), json!("no_password"));
        attrs.insert("decryption_authenticated".into(), json!(false));
        attrs.insert("cluster_name".into(), json!(cluster.name));
        if let Some(ref cc) = doc.current_context {
            attrs.insert("current_context".into(), json!(cc));
        }
        if let Some(ref server) = cluster.cluster.server {
            attrs.insert("server".into(), json!(server));
        }
        sink.artifact(Artifact {
            artifact_type: "app.credential".into(),
            category: "credential-access".into(),
            timestamp: None,
            attributes: attrs,
            provenance: make_provenance(
                source,
                &input.input_id,
                "offline Kubernetes kubeconfig YAML recovery",
                &sha256,
            ),
            sensitivity: "private".into(),
        })?;
        stats.artifacts += 1;
    }

    sink.progress(bytes_read, Some(bytes_read), "Kubernetes kubeconfig recovery complete")?;
    Ok(stats)
}
