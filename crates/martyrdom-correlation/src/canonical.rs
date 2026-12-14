use crate::{
    AccountProperty, CanonicalizationPolicy, CorrelationError, EmailLocalPartPolicy, FileProperty,
    PropertyInput, PropertyType, Result,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CanonicalProperty {
    pub property_type: PropertyType,
    pub value: String,
    pub display_hint: String,
}

pub(crate) fn canonicalize(
    input: &PropertyInput,
    policy: &CanonicalizationPolicy,
) -> Result<Vec<CanonicalProperty>> {
    match input {
        PropertyInput::File(file) => canonicalize_file(file),
        PropertyInput::Domain(value) => {
            let value = canonical_domain(value)?;
            Ok(vec![CanonicalProperty {
                property_type: PropertyType::Domain,
                display_hint: value.clone(),
                value,
            }])
        }
        PropertyInput::Email(value) => {
            let value = canonical_email(value, policy.email_local_part)?;
            Ok(vec![CanonicalProperty {
                property_type: PropertyType::Email,
                display_hint: email_hint(&value),
                value,
            }])
        }
        PropertyInput::Phone(value) => {
            let value = canonical_phone(value, policy)?;
            Ok(vec![CanonicalProperty {
                property_type: PropertyType::Phone,
                display_hint: phone_hint(&value),
                value,
            }])
        }
        PropertyInput::Account(value) => {
            let (value, hint) = canonical_account(value)?;
            Ok(vec![CanonicalProperty {
                property_type: PropertyType::Account,
                value,
                display_hint: hint,
            }])
        }
    }
}

fn canonicalize_file(file: &FileProperty) -> Result<Vec<CanonicalProperty>> {
    let mut values = Vec::with_capacity(4);
    for (property_type, digest, expected) in [
        (PropertyType::FileMd5, file.md5.as_deref(), 32),
        (PropertyType::FileSha1, file.sha1.as_deref(), 40),
        (PropertyType::FileSha256, file.sha256.as_deref(), 64),
    ] {
        if let Some(digest) = digest {
            let value = canonical_digest(digest, expected)?;
            values.push(CanonicalProperty {
                property_type,
                display_hint: value.clone(),
                value,
            });
        }
    }
    if let Some(path) = file.path.as_deref() {
        let value = canonical_path(path, file.case_insensitive_path)?;
        values.push(CanonicalProperty {
            property_type: PropertyType::FilePath,
            display_hint: path_hint(&value),
            value,
        });
    }
    if values.is_empty() {
        return Err(CorrelationError::EmptyProperty);
    }
    Ok(values)
}

fn canonical_digest(input: &str, expected_length: usize) -> Result<String> {
    let value = input.trim();
    if value.len() != expected_length || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CorrelationError::invalid(
            "file hash",
            format!("expected {expected_length} hexadecimal characters"),
        ));
    }
    Ok(value.to_ascii_lowercase())
}

fn canonical_domain(input: &str) -> Result<String> {
    let trimmed = input.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.contains(['/', ':', '@']) {
        return Err(CorrelationError::invalid("domain", "not a bare DNS name"));
    }
    let ascii = idna::domain_to_ascii(trimmed)
        .map_err(|_| CorrelationError::invalid("domain", "IDNA conversion failed"))?
        .to_ascii_lowercase();
    if ascii.len() > 253
        || ascii.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(CorrelationError::invalid("domain", "invalid DNS label"));
    }
    Ok(ascii)
}

fn canonical_email(input: &str, local_policy: EmailLocalPartPolicy) -> Result<String> {
    let value = input.trim();
    if value.len() > 320 || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(CorrelationError::invalid(
            "email",
            "invalid length or control character",
        ));
    }
    let (local, domain) = value
        .rsplit_once('@')
        .ok_or_else(|| CorrelationError::invalid("email", "missing @ separator"))?;
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || local.chars().any(char::is_whitespace)
    {
        return Err(CorrelationError::invalid("email", "invalid local part"));
    }
    let local = match local_policy {
        EmailLocalPartPolicy::Preserve => local.to_owned(),
        EmailLocalPartPolicy::AsciiLowercase => local.to_ascii_lowercase(),
    };
    Ok(format!("{local}@{}", canonical_domain(domain)?))
}

fn canonical_phone(input: &str, policy: &CanonicalizationPolicy) -> Result<String> {
    let trimmed = input.trim();
    let international = trimmed.starts_with('+');
    let mut digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    let allowed = trimmed.chars().all(|character| {
        character.is_ascii_digit() || matches!(character, '+' | '-' | '(' | ')' | '.' | ' ' | '\t')
    });
    if !allowed || trimmed.matches('+').count() > usize::from(international) {
        return Err(CorrelationError::invalid("phone", "unsupported characters"));
    }
    if !international {
        let calling_code = policy
            .default_phone_calling_code
            .as_deref()
            .ok_or_else(|| {
                CorrelationError::invalid(
                    "phone",
                    "national number requires a default calling code",
                )
            })?;
        if !calling_code.bytes().all(|byte| byte.is_ascii_digit()) || calling_code.is_empty() {
            return Err(CorrelationError::invalid(
                "default phone calling code",
                "must contain digits",
            ));
        }
        if let Some(prefix) = policy.phone_trunk_prefix.as_deref()
            && !prefix.is_empty()
        {
            digits = digits.strip_prefix(prefix).unwrap_or(&digits).to_owned();
        }
        digits.insert_str(0, calling_code);
    }
    if !(7..=15).contains(&digits.len()) || digits.starts_with('0') {
        return Err(CorrelationError::invalid(
            "phone",
            "canonical international number must contain 7 to 15 digits and not start with zero",
        ));
    }
    Ok(format!("+{digits}"))
}

fn canonical_account(input: &AccountProperty) -> Result<(String, String)> {
    let service = input.service.trim().to_ascii_lowercase();
    if service.is_empty()
        || service.len() > 128
        || !service
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
    {
        return Err(CorrelationError::invalid(
            "account service",
            "must be a stable ASCII namespace",
        ));
    }
    let identifier = input.identifier.trim();
    if identifier.is_empty() || identifier.len() > 512 || identifier.chars().any(char::is_control) {
        return Err(CorrelationError::invalid(
            "account identifier",
            "invalid length or control character",
        ));
    }
    let identifier = if input.case_insensitive_identifier {
        identifier.to_ascii_lowercase()
    } else {
        identifier.to_owned()
    };
    let hint = format!("{service}:{}", masked_prefix(&identifier));
    let value = serde_json::to_string(&(service, identifier))?;
    Ok((value, hint))
}

fn canonical_path(input: &str, case_insensitive: bool) -> Result<String> {
    let input = input.trim().replace('\\', "/");
    if input.is_empty()
        || input.starts_with('/')
        || input.as_bytes().get(1) == Some(&b':')
        || input.contains('\0')
    {
        return Err(CorrelationError::invalid(
            "file path",
            "must be a non-empty source-relative path",
        ));
    }
    let mut components = Vec::new();
    for component in input.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                return Err(CorrelationError::invalid(
                    "file path",
                    "parent traversal is not canonicalizable",
                ));
            }
            value => components.push(value),
        }
    }
    if components.is_empty() {
        return Err(CorrelationError::invalid(
            "file path",
            "path has no components",
        ));
    }
    let value = components.join("/");
    Ok(if case_insensitive {
        value.to_ascii_lowercase()
    } else {
        value
    })
}

fn masked_prefix(value: &str) -> String {
    let mut characters = value.chars();
    let first = characters.next().unwrap_or('*');
    if characters.next().is_some() {
        format!("{first}***")
    } else {
        "*".to_owned()
    }
}

fn email_hint(value: &str) -> String {
    let (local, domain) = value.rsplit_once('@').unwrap_or(("", value));
    format!("{}@{domain}", masked_prefix(local))
}

fn phone_hint(value: &str) -> String {
    let suffix = value.chars().rev().take(4).collect::<String>();
    format!("+***{}", suffix.chars().rev().collect::<String>())
}

fn path_hint(value: &str) -> String {
    let name = value.rsplit('/').next().unwrap_or(value);
    format!("…/{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_use_idna_and_lowercase() {
        assert_eq!(
            canonical_domain("BÜCHER.Example.").unwrap(),
            "xn--bcher-kva.example"
        );
        assert!(canonical_domain("https://example.com").is_err());
    }

    #[test]
    fn email_local_part_is_not_silently_folded() {
        assert_eq!(
            canonical_email("Alice@Example.COM", EmailLocalPartPolicy::Preserve).unwrap(),
            "Alice@example.com"
        );
    }

    #[test]
    fn phone_requires_context_for_national_numbers() {
        assert!(canonical_phone("0412 345 678", &CanonicalizationPolicy::default()).is_err());
        let policy = CanonicalizationPolicy {
            default_phone_calling_code: Some("61".into()),
            ..CanonicalizationPolicy::default()
        };
        assert_eq!(
            canonical_phone("0412 345 678", &policy).unwrap(),
            "+61412345678"
        );
    }

    #[test]
    fn file_input_expands_hashes_and_path() {
        let input = PropertyInput::File(FileProperty {
            md5: Some("A".repeat(32)),
            path: Some("Users\\Alice\\doc.txt".into()),
            case_insensitive_path: true,
            ..FileProperty::default()
        });
        let values = canonicalize(&input, &CanonicalizationPolicy::default()).unwrap();
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].value, "a".repeat(32));
        assert_eq!(values[1].value, "users/alice/doc.txt");
    }
}
