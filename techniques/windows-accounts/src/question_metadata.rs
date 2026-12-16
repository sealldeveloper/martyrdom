//! Bounded question-text metadata only. No answer/hash/opaque value is retained.
use notatin::cell_value::CellValue;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::ParseConfig;

const MAX_QUESTIONS: usize = 64;
const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum QuestionState {
    #[default]
    NotPresent,
    Parsed,
    UnsupportedValueType,
    UnparsedFormat,
    InvalidSchema,
    LimitExceeded,
}

impl QuestionState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::NotPresent => "NOT_PRESENT_IN_SELECTED_RECORD",
            Self::Parsed => "PARSED",
            Self::UnsupportedValueType => "UNSUPPORTED_VALUE_TYPE",
            Self::UnparsedFormat => "UNPARSED_FORMAT",
            Self::InvalidSchema => "INVALID_QUESTION_SCHEMA",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct QuestionMetadata {
    pub(crate) present: bool,
    pub(crate) state: QuestionState,
    pub(crate) count: Option<usize>,
    pub(crate) questions: Vec<String>,
}

// Derived serde visitors skip unknown values using IgnoredAny. In particular,
// no answer field exists in these types and no generic JSON Value is built.
#[derive(Deserialize)]
struct QuestionDocument {
    questions: Vec<QuestionText>,
}
#[derive(Deserialize)]
struct QuestionText(#[serde(deserialize_with = "object_only")] QuestionFields);
#[derive(Deserialize)]
struct QuestionFields {
    question: String,
}

// serde structs normally also accept positional JSON sequences. Require actual
// objects at both levels so arrays cannot masquerade as question records.
fn object_only<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectVisitor<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectVisitor<T> {
        type Value = T;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a question metadata object")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_map(ObjectVisitor(std::marker::PhantomData))
}

impl QuestionMetadata {
    pub(crate) fn parse(value: Option<&CellValue>, config: ParseConfig) -> Self {
        let Some(value) = value else {
            return Self::default();
        };
        let mut result = Self {
            present: true,
            ..Self::default()
        };
        let bytes = match value {
            CellValue::Binary(bytes) => bytes.as_slice(),
            CellValue::String(text) => text.as_bytes(),
            _ => {
                result.state = QuestionState::UnsupportedValueType;
                return result;
            }
        };
        if bytes.len() > config.max_text_bytes {
            result.state = QuestionState::LimitExceeded;
            return result;
        }
        let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
        if !bounded_json_depth(bytes) {
            result.state = QuestionState::LimitExceeded;
            return result;
        }
        let mut deserializer = serde_json::Deserializer::from_slice(bytes);
        let parsed = object_only::<_, QuestionDocument>(&mut deserializer)
            .and_then(|document| deserializer.end().map(|()| document));
        let document = match parsed {
            Ok(document) => document,
            Err(error) => {
                result.state = match error.classify() {
                    serde_json::error::Category::Data => QuestionState::InvalidSchema,
                    _ => QuestionState::UnparsedFormat,
                };
                return result; // Never stringify/log the error or input value.
            }
        };
        let limit = MAX_QUESTIONS.min(usize::try_from(config.max_records).unwrap_or(usize::MAX));
        if document.questions.len() > limit {
            result.state = QuestionState::LimitExceeded;
            return result;
        }
        if document
            .questions
            .iter()
            .any(|entry| entry.0.question.trim().is_empty())
        {
            result.state = QuestionState::InvalidSchema;
            return result;
        }
        result.state = QuestionState::Parsed;
        result.count = Some(document.questions.len());
        result.questions = document
            .questions
            .into_iter()
            .map(|entry| entry.0.question)
            .collect();
        result
    }

    pub(crate) fn add_attributes(&self, attributes: &mut Map<String, Value>) {
        attributes.insert("reset_data_present".into(), Value::Bool(self.present));
        attributes.insert(
            "security_question_processing_state".into(),
            Value::String(self.state.as_str().into()),
        );
        attributes.insert(
            "security_question_count_known".into(),
            Value::Bool(self.count.is_some()),
        );
        if let Some(count) = self.count {
            attributes.insert(
                "security_question_count".into(),
                Value::String(count.to_string()),
            );
        }
        if !self.questions.is_empty() {
            attributes.insert(
                "security_questions".into(),
                serde_json::json!(&self.questions),
            );
        }
    }
}

fn bounded_json_depth(bytes: &[u8]) -> bool {
    let (mut depth, mut quoted, mut escaped) = (0_usize, false, false);
    for &byte in bytes {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > MAX_JSON_DEPTH {
                        return false;
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }
    true // The typed deserializer, not this depth budget, validates JSON syntax.
}
