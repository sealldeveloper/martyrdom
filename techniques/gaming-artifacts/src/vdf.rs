//! Pure-Rust Valve KeyValues (VDF) text parser with strict bounded nesting depth.

/// Maximum allowed `{ ... }` nesting depth.
pub const MAX_VDF_DEPTH: usize = 32;
/// Maximum total key-value entries allowed in a single VDF document.
pub const MAX_VDF_ENTRIES: usize = 500_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VdfError {
    MaxDepthExceeded,
    MaxEntriesExceeded,
    UnterminatedString,
    UnexpectedToken,
    UnexpectedEof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VdfValue {
    String(String),
    Object(VdfObject),
}

impl VdfValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            Self::Object(_) => None,
        }
    }

    pub fn as_object(&self) -> Option<&VdfObject> {
        match self {
            Self::Object(o) => Some(o),
            Self::String(_) => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VdfObject {
    pub entries: Vec<(String, VdfValue)>,
}

impl VdfObject {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Case-insensitive lookup returning the first matching value.
    pub fn get(&self, key: &str) -> Option<&VdfValue> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }

    /// Case-insensitive lookup for a string value.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(VdfValue::as_str)
    }

    /// Case-insensitive lookup for a nested object.
    pub fn get_obj(&self, key: &str) -> Option<&VdfObject> {
        self.get(key).and_then(VdfValue::as_object)
    }

    /// Navigate a case-insensitive path of nested objects.
    pub fn get_path(&self, path: &[&str]) -> Option<&VdfObject> {
        let mut current = self;
        for segment in path {
            current = current.get_obj(segment)?;
        }
        Some(current)
    }
}

/// Parse a Valve KeyValues (VDF) text document into a root `VdfObject`.
pub fn parse_vdf(input: &str) -> Result<VdfObject, VdfError> {
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut parser = Parser {
        bytes: stripped.as_bytes(),
        src: stripped,
        pos: 0,
        entries: 0,
    };
    parser.parse_object(0, false)
}

struct Parser<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
    entries: usize,
}

impl<'a> Parser<'a> {
    fn parse_object(
        &mut self,
        depth: usize,
        expect_closing_brace: bool,
    ) -> Result<VdfObject, VdfError> {
        if depth > MAX_VDF_DEPTH {
            return Err(VdfError::MaxDepthExceeded);
        }
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.pos >= self.bytes.len() {
                if expect_closing_brace {
                    return Err(VdfError::UnexpectedEof);
                }
                break;
            }
            if self.bytes[self.pos] == b'}' {
                if !expect_closing_brace {
                    return Err(VdfError::UnexpectedToken);
                }
                self.pos += 1;
                break;
            }
            if self.bytes[self.pos] == b'{' {
                return Err(VdfError::UnexpectedToken);
            }

            let key = self.parse_token()?;
            self.skip_ws_and_comments();
            self.skip_conditional_tag();
            self.skip_ws_and_comments();

            if self.pos >= self.bytes.len() {
                return Err(VdfError::UnexpectedEof);
            }

            self.entries += 1;
            if self.entries > MAX_VDF_ENTRIES {
                return Err(VdfError::MaxEntriesExceeded);
            }

            let val = if self.bytes[self.pos] == b'{' {
                self.pos += 1;
                let obj = self.parse_object(depth + 1, true)?;
                self.skip_ws_and_comments();
                self.skip_conditional_tag();
                VdfValue::Object(obj)
            } else if self.bytes[self.pos] == b'}' {
                return Err(VdfError::UnexpectedToken);
            } else {
                let s = self.parse_token()?;
                self.skip_ws_and_comments();
                self.skip_conditional_tag();
                VdfValue::String(s)
            };

            entries.push((key, val));
        }
        Ok(VdfObject { entries })
    }

    fn skip_ws_and_comments(&mut self) {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
                continue;
            }
            if b == b'/' && self.pos + 1 < self.bytes.len() && self.bytes[self.pos + 1] == b'/' {
                self.pos += 2;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }

    /// Skip optional Valve platform conditionals like `[$WIN32]` or `[!$OSX]`.
    fn skip_conditional_tag(&mut self) {
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'[' {
            let start = self.pos;
            self.pos += 1;
            while self.pos < self.bytes.len()
                && self.bytes[self.pos] != b']'
                && self.bytes[self.pos] != b'\n'
            {
                self.pos += 1;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                self.pos += 1;
            } else {
                // Not a well-formed conditional; rewind so normal parser rejects it.
                self.pos = start;
            }
        }
    }

    fn parse_token(&mut self) -> Result<String, VdfError> {
        if self.pos >= self.bytes.len() {
            return Err(VdfError::UnexpectedEof);
        }
        if self.bytes[self.pos] == b'"' {
            self.parse_quoted_string()
        } else {
            self.parse_unquoted_token()
        }
    }

    fn parse_quoted_string(&mut self) -> Result<String, VdfError> {
        self.pos += 1; // skip opening '"'
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => {
                    if self.pos > chunk_start {
                        out.push_str(&self.src[chunk_start..self.pos]);
                    }
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    if self.pos > chunk_start {
                        out.push_str(&self.src[chunk_start..self.pos]);
                    }
                    self.pos += 1;
                    if self.pos >= self.bytes.len() {
                        return Err(VdfError::UnterminatedString);
                    }
                    let esc = self.bytes[self.pos];
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => {
                            out.push('\\');
                            if let Some(ch) = self.src[self.pos..].chars().next() {
                                out.push(ch);
                                self.pos += ch.len_utf8();
                                chunk_start = self.pos;
                                continue;
                            }
                        }
                    }
                    self.pos += 1;
                    chunk_start = self.pos;
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(VdfError::UnterminatedString)
    }

    fn parse_unquoted_token(&mut self) -> Result<String, VdfError> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() || matches!(b, b'{' | b'}' | b'"') {
                break;
            }
            if b == b'/' && self.pos + 1 < self.bytes.len() && self.bytes[self.pos + 1] == b'/' {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(VdfError::UnexpectedToken);
        }
        Ok(self.src[start..self.pos].to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_vdf_with_escapes_and_comments() {
        let doc = r#"
        // Top-level comment
        "users"
        {
            "76561198000000001" // inline comment
            {
                "AccountName" "alice"
                "PersonaName" "Alice \"Ace\" \\ 1"
                "BasePath"    "C:\\Program Files (x86)\\Steam"
            }
        }
        "#;
        let root = parse_vdf(doc).unwrap();
        let users = root.get_obj("users").unwrap();
        let u = users.get_obj("76561198000000001").unwrap();
        assert_eq!(u.get_str("accountname"), Some("alice"));
        assert_eq!(u.get_str("PersonaName"), Some("Alice \"Ace\" \\ 1"));
        assert_eq!(u.get_str("BasePath"), Some(r"C:\Program Files (x86)\Steam"));
    }

    #[test]
    fn enforces_max_nesting_depth_32() {
        let mut s = String::new();
        for i in 0..=MAX_VDF_DEPTH {
            s.push_str(&format!("\"k{i}\" {{\n"));
        }
        s.push_str("\"leaf\" \"v\"\n");
        for _ in 0..=MAX_VDF_DEPTH {
            s.push_str("}\n");
        }
        assert_eq!(parse_vdf(&s), Err(VdfError::MaxDepthExceeded));

        let mut ok = String::new();
        for i in 0..MAX_VDF_DEPTH {
            ok.push_str(&format!("\"k{i}\" {{\n"));
        }
        ok.push_str("\"leaf\" \"v\"\n");
        for _ in 0..MAX_VDF_DEPTH {
            ok.push_str("}\n");
        }
        assert!(parse_vdf(&ok).is_ok());
    }

    #[test]
    fn preserves_connect_cache_sections_during_parsing() {
        let doc = r#"
        "InstallConfigStore"
        {
            "ConnectCache"
            {
                "secret_key_id" "01000000SUPERSECRETTOKENVALUE"
            }
            "BaseInstallFolder_1" "D:\\SteamLibrary"
        }
        "#;
        let root = parse_vdf(doc).unwrap();
        let store = root.get_obj("InstallConfigStore").unwrap();
        let cc = store.get_obj("ConnectCache").unwrap();
        assert_eq!(cc.len(), 1);
        assert_eq!(cc.entries[0].0, "secret_key_id");
        assert_eq!(cc.entries[0].1.as_str(), Some("01000000SUPERSECRETTOKENVALUE"));
        assert_eq!(
            store.get_str("BaseInstallFolder_1"),
            Some(r"D:\SteamLibrary")
        );
    }
}
