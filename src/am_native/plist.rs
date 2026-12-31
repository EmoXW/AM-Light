//! Pure-Rust Apple XML property list (plist 1.0) value model, parser and
//! deterministic encoder.
//!
//! This module ports the reference Go `internal/plist` package without any
//! XML or plist crate. It covers the elements exchanged with Apple's Store
//! endpoints: `dict`, `key`, `array`, `string`, `integer`, `real`, `true`,
//! `false`, `data` (base64) and `date`.
//!
//! The parser is deliberately strict about structure (unclosed tags,
//! mismatched end tags, values missing keys and trailing content are errors)
//! while remaining tolerant of XML declarations, DOCTYPE declarations,
//! comments, processing instructions, CDATA sections and the predefined or
//! numeric XML entities. Malformed input always returns [`PlistError`]; the
//! parser never panics.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::engine::Engine as _;
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;
use std::fmt;

const XML_HEADER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
const PLIST_DOCTYPE: &str = "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n";
const DATA_LINE_WIDTH: usize = 76;

/// Errors returned by plist/JSON decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlistError {
    /// The input contained no value (empty, whitespace or comments only).
    EmptyDocument,
    /// Malformed XML/plist syntax; the message includes a byte offset.
    Syntax(String),
    /// A well-formed element that is not part of the plist vocabulary.
    UnsupportedTag(String),
    /// `<integer>` content was not a valid signed or unsigned 64-bit value.
    InvalidInteger(String),
    /// `<real>` content could not be parsed as `f64`.
    InvalidReal(String),
    /// `<data>` content was not valid base64.
    InvalidBase64(String),
    /// `<date>` content was not a valid RFC 3339 timestamp.
    InvalidDate(String),
    /// JSON decoding failed in [`decode_json_or_plist`].
    Json(String),
}

impl fmt::Display for PlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDocument => f.write_str("plist: empty document"),
            Self::Syntax(message) => write!(f, "plist: {message}"),
            Self::UnsupportedTag(tag) => write!(f, "plist: unsupported or misplaced <{tag}>"),
            Self::InvalidInteger(text) => write!(f, "plist: invalid integer {text:?}"),
            Self::InvalidReal(text) => write!(f, "plist: invalid real {text:?}"),
            Self::InvalidBase64(detail) => write!(f, "plist: invalid base64 data: {detail}"),
            Self::InvalidDate(text) => write!(f, "plist: invalid date {text:?}"),
            Self::Json(message) => write!(f, "plist: invalid JSON: {message}"),
        }
    }
}

impl std::error::Error for PlistError {}

/// A decoded property-list value.
///
/// `Integer` holds values in `i64` range, `Unsigned` holds values above
/// `i64::MAX` (matching the reference decoder's `int64`/`uint64` split), and
/// `Date` preserves the validated RFC 3339 text of `<date>` elements.
/// Dictionaries use a [`BTreeMap`] so keys are always ordered
/// deterministically.
#[derive(Clone, Debug, PartialEq)]
pub enum PlistValue {
    Bool(bool),
    Integer(i64),
    Unsigned(u64),
    Real(f64),
    String(String),
    Data(Vec<u8>),
    Date(String),
    Array(Vec<PlistValue>),
    Dict(BTreeMap<String, PlistValue>),
}

impl PlistValue {
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            Self::Unsigned(value) => i64::try_from(*value).ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Integer(value) => u64::try_from(*value).ok(),
            Self::Unsigned(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Integer(value) => Some(*value as f64),
            Self::Unsigned(value) => Some(*value as f64),
            Self::Real(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Self::Data(value) => Some(value.as_slice()),
            _ => None,
        }
    }

    pub fn as_date(&self) -> Option<&str> {
        match self {
            Self::Date(value) => Some(value.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            Self::Array(value) => Some(value.as_slice()),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&BTreeMap<String, PlistValue>> {
        match self {
            Self::Dict(value) => Some(value),
            _ => None,
        }
    }

    /// Looks up a key when `self` is a dictionary; returns `None` for other
    /// variants or a missing key.
    pub fn get(&self, key: &str) -> Option<&PlistValue> {
        match self {
            Self::Dict(map) => map.get(key),
            _ => None,
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|value| value.as_str())
    }

    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(|value| value.as_u64())
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(|value| value.as_bool())
    }
}

impl From<bool> for PlistValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for PlistValue {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<u64> for PlistValue {
    fn from(value: u64) -> Self {
        Self::Unsigned(value)
    }
}

impl From<f64> for PlistValue {
    fn from(value: f64) -> Self {
        Self::Real(value)
    }
}

impl From<String> for PlistValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for PlistValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<Vec<u8>> for PlistValue {
    fn from(value: Vec<u8>) -> Self {
        Self::Data(value)
    }
}

impl From<Vec<PlistValue>> for PlistValue {
    fn from(value: Vec<PlistValue>) -> Self {
        Self::Array(value)
    }
}

impl From<BTreeMap<String, PlistValue>> for PlistValue {
    fn from(value: BTreeMap<String, PlistValue>) -> Self {
        Self::Dict(value)
    }
}

/// Parses an Apple XML plist document.
///
/// Accepts a `<plist>` wrapper (with XML declaration, DOCTYPE, comments and
/// whitespace around it) as well as a bare value element such as `<dict>`.
pub fn parse_xml(input: &str) -> Result<PlistValue, PlistError> {
    let mut parser = Parser::new(input);
    parser.parse_document()
}

/// Encodes `value` as a deterministic Apple XML plist 1.0 document.
///
/// Dictionary keys are emitted in sorted order, arrays keep their order and
/// base64 `<data>` lines wrap at 76 columns, matching the reference encoder's
/// tab-indented layout.
pub fn encode_xml(value: &PlistValue) -> String {
    let mut out = String::new();
    out.push_str(XML_HEADER);
    out.push_str(PLIST_DOCTYPE);
    out.push_str("<plist version=\"1.0\">\n");
    encode_value(&mut out, value, 0);
    out.push_str("</plist>\n");
    out
}

/// Decodes either JSON (objects, arrays or scalars) or an XML plist.
///
/// Input starting with `<` (after an optional UTF-8 BOM and whitespace) is
/// parsed as XML; everything else is parsed as JSON. JSON `null` has no plist
/// equivalent and is represented as an empty [`PlistValue::String`], which
/// mirrors how the Go auth code treats nil response fields as empty strings.
/// JSON numbers become `Integer`/`Unsigned` when they fit and `Real` otherwise.
pub fn decode_json_or_plist(input: &str) -> Result<PlistValue, PlistError> {
    let without_bom = input.strip_prefix('\u{feff}').unwrap_or(input);
    let trimmed = without_bom.trim_start();
    if trimmed.is_empty() {
        return Err(PlistError::EmptyDocument);
    }
    if trimmed.starts_with('<') {
        return parse_xml(without_bom);
    }
    let json: JsonValue =
        serde_json::from_str(trimmed).map_err(|err| PlistError::Json(err.to_string()))?;
    Ok(json_to_plist(json))
}

fn json_to_plist(value: JsonValue) -> PlistValue {
    match value {
        JsonValue::Null => PlistValue::String(String::new()),
        JsonValue::Bool(value) => PlistValue::Bool(value),
        JsonValue::Number(number) => {
            if let Some(value) = number.as_i64() {
                PlistValue::Integer(value)
            } else if let Some(value) = number.as_u64() {
                PlistValue::Unsigned(value)
            } else {
                PlistValue::Real(number.as_f64().unwrap_or_default())
            }
        }
        JsonValue::String(value) => PlistValue::String(value),
        JsonValue::Array(items) => {
            PlistValue::Array(items.into_iter().map(json_to_plist).collect())
        }
        JsonValue::Object(map) => PlistValue::Dict(
            map.into_iter()
                .map(|(key, value)| (key, json_to_plist(value)))
                .collect(),
        ),
    }
}

fn encode_value(out: &mut String, value: &PlistValue, depth: usize) {
    match value {
        PlistValue::Bool(true) => {
            push_indent(out, depth);
            out.push_str("<true/>\n");
        }
        PlistValue::Bool(false) => {
            push_indent(out, depth);
            out.push_str("<false/>\n");
        }
        PlistValue::Integer(number) => {
            push_indent(out, depth);
            out.push_str("<integer>");
            out.push_str(&number.to_string());
            out.push_str("</integer>\n");
        }
        PlistValue::Unsigned(number) => {
            push_indent(out, depth);
            out.push_str("<integer>");
            out.push_str(&number.to_string());
            out.push_str("</integer>\n");
        }
        PlistValue::Real(number) => {
            push_indent(out, depth);
            out.push_str("<real>");
            out.push_str(&format_real(*number));
            out.push_str("</real>\n");
        }
        PlistValue::String(text) => {
            push_indent(out, depth);
            out.push_str("<string>");
            escape_xml_into(out, text);
            out.push_str("</string>\n");
        }
        PlistValue::Data(bytes) => {
            push_indent(out, depth);
            out.push_str("<data>\n");
            let encoded = STANDARD.encode(bytes.as_slice());
            for chunk in encoded.as_bytes().chunks(DATA_LINE_WIDTH) {
                push_indent(out, depth);
                if let Ok(text) = std::str::from_utf8(chunk) {
                    out.push_str(text);
                }
                out.push('\n');
            }
            push_indent(out, depth);
            out.push_str("</data>\n");
        }
        PlistValue::Date(text) => {
            push_indent(out, depth);
            out.push_str("<date>");
            escape_xml_into(out, text);
            out.push_str("</date>\n");
        }
        PlistValue::Array(items) => {
            push_indent(out, depth);
            if items.is_empty() {
                out.push_str("<array/>\n");
                return;
            }
            out.push_str("<array>\n");
            for item in items {
                encode_value(out, item, depth + 1);
            }
            push_indent(out, depth);
            out.push_str("</array>\n");
        }
        PlistValue::Dict(map) => {
            push_indent(out, depth);
            if map.is_empty() {
                out.push_str("<dict/>\n");
                return;
            }
            out.push_str("<dict>\n");
            for (key, item) in map {
                push_indent(out, depth + 1);
                out.push_str("<key>");
                escape_xml_into(out, key);
                out.push_str("</key>\n");
                encode_value(out, item, depth + 1);
            }
            push_indent(out, depth);
            out.push_str("</dict>\n");
        }
    }
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push('\t');
    }
}

fn format_real(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else if value == f64::INFINITY {
        "inf".to_owned()
    } else if value == f64::NEG_INFINITY {
        "-inf".to_owned()
    } else {
        value.to_string()
    }
}

fn escape_xml_into(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
}

#[derive(Debug)]
struct StartTag {
    name: String,
    self_closing: bool,
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        let pos = if src.starts_with('\u{feff}') {
            '\u{feff}'.len_utf8()
        } else {
            0
        };
        Self { src, pos }
    }

    fn rest(&self) -> &'a str {
        let src: &'a str = self.src;
        &src[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn syntax<T>(&self, message: impl Into<String>) -> Result<T, PlistError> {
        Err(PlistError::Syntax(format!(
            "{} at byte {}",
            message.into(),
            self.pos
        )))
    }

    fn skip_misc(&mut self) -> Result<(), PlistError> {
        loop {
            self.skip_ws();
            if self.rest().starts_with("<!--") {
                self.skip_comment()?;
            } else if self.rest().starts_with("<?") {
                self.skip_pi()?;
            } else if starts_with_ascii_ci(self.rest(), "<!DOCTYPE") {
                self.skip_doctype()?;
            } else {
                return Ok(());
            }
        }
    }

    fn skip_comment(&mut self) -> Result<(), PlistError> {
        self.pos += "<!--".len();
        match self.rest().find("-->") {
            Some(end) => {
                self.pos += end + "-->".len();
                Ok(())
            }
            None => self.syntax("unterminated XML comment"),
        }
    }

    fn skip_pi(&mut self) -> Result<(), PlistError> {
        self.pos += "<?".len();
        match self.rest().find("?>") {
            Some(end) => {
                self.pos += end + "?>".len();
                Ok(())
            }
            None => self.syntax("unterminated XML processing instruction"),
        }
    }

    fn skip_doctype(&mut self) -> Result<(), PlistError> {
        self.pos += "<!DOCTYPE".len();
        let mut quote: Option<char> = None;
        let mut bracket_depth = 0usize;
        while let Some(ch) = self.bump() {
            match quote {
                Some(active) => {
                    if ch == active {
                        quote = None;
                    }
                }
                None => match ch {
                    '"' | '\'' => quote = Some(ch),
                    '[' => bracket_depth += 1,
                    ']' => bracket_depth = bracket_depth.saturating_sub(1),
                    '>' if bracket_depth == 0 => return Ok(()),
                    _ => {}
                },
            }
        }
        self.syntax("unterminated DOCTYPE declaration")
    }

    fn parse_cdata(&mut self) -> Result<&'a str, PlistError> {
        self.pos += "<![CDATA[".len();
        let rest = self.rest();
        match rest.find("]]>") {
            Some(end) => {
                let text = &rest[..end];
                self.pos += end + "]]>".len();
                Ok(text)
            }
            None => self.syntax("unterminated CDATA section"),
        }
    }

    fn parse_start_tag(&mut self) -> Result<StartTag, PlistError> {
        if !self.rest().starts_with('<') {
            return self.syntax("expected '<'");
        }
        self.pos += 1;
        if self.rest().starts_with('/')
            || self.rest().starts_with('!')
            || self.rest().starts_with('?')
        {
            return self.syntax("expected an XML start tag");
        }
        let name_start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() || ch == '/' || ch == '>' {
                break;
            }
            if ch == '<' {
                return self.syntax("malformed start tag");
            }
            self.pos += ch.len_utf8();
        }
        if self.pos == name_start {
            return self.syntax("empty element name");
        }
        let name = self.src[name_start..self.pos].to_owned();
        loop {
            self.skip_ws();
            if self.is_eof() {
                return self.syntax(format!("unterminated <{name}> start tag"));
            }
            if self.rest().starts_with("/>") {
                self.pos += 2;
                return Ok(StartTag {
                    name,
                    self_closing: true,
                });
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                return Ok(StartTag {
                    name,
                    self_closing: false,
                });
            }
            let attr_start = self.pos;
            while let Some(ch) = self.peek() {
                if ch.is_whitespace() || ch == '=' || ch == '/' || ch == '>' {
                    break;
                }
                if ch == '<' {
                    return self.syntax(format!("malformed attribute in <{name}>"));
                }
                self.pos += ch.len_utf8();
            }
            if self.pos == attr_start {
                return self.syntax(format!("malformed attribute in <{name}>"));
            }
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return self.syntax(format!("expected '=' after attribute in <{name}>"));
            }
            self.pos += 1;
            self.skip_ws();
            let quote = match self.bump() {
                Some(q @ ('"' | '\'')) => q,
                _ => return self.syntax(format!("expected quoted attribute value in <{name}>")),
            };
            match self.rest().find(quote) {
                Some(end) => self.pos += end + 1,
                None => {
                    return self.syntax(format!("unterminated attribute value in <{name}>"));
                }
            }
        }
    }

    fn parse_end_tag(&mut self) -> Result<&'a str, PlistError> {
        if !self.rest().starts_with("</") {
            return self.syntax("expected an XML end tag");
        }
        self.pos += 2;
        self.skip_ws();
        let name_start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() || ch == '>' {
                break;
            }
            if ch == '<' || ch == '/' {
                return self.syntax("malformed end tag");
            }
            self.pos += ch.len_utf8();
        }
        if self.pos == name_start {
            return self.syntax("empty end tag name");
        }
        let src: &'a str = self.src;
        let name = &src[name_start..self.pos];
        self.skip_ws();
        if !self.rest().starts_with('>') {
            return self.syntax(format!("expected '>' to close </{name}>"));
        }
        self.pos += 1;
        Ok(name)
    }

    fn parse_document(&mut self) -> Result<PlistValue, PlistError> {
        self.skip_misc()?;
        if self.is_eof() {
            return Err(PlistError::EmptyDocument);
        }
        if !self.rest().starts_with('<') {
            return self.syntax("expected an XML element");
        }
        let tag = self.parse_start_tag()?;
        let value = if tag.name.as_str() == "plist" {
            if tag.self_closing {
                return self.syntax("empty <plist>");
            }
            self.skip_misc()?;
            if self.is_eof() {
                return self.syntax("unterminated <plist>");
            }
            if self.rest().starts_with("</") {
                let _ = self.parse_end_tag()?;
                return self.syntax("empty <plist>");
            }
            let value = self.parse_next_value()?;
            self.skip_misc()?;
            if self.is_eof() {
                return self.syntax("unterminated <plist>");
            }
            let end = self.parse_end_tag()?;
            if end != "plist" {
                return self.syntax(format!("expected </plist>, got </{end}>"));
            }
            value
        } else {
            self.parse_element(&tag)?
        };
        self.skip_misc()?;
        if !self.is_eof() {
            return self.syntax("unexpected trailing content after root value");
        }
        Ok(value)
    }

    fn parse_next_value(&mut self) -> Result<PlistValue, PlistError> {
        self.skip_misc()?;
        if self.is_eof() {
            return self.syntax("unexpected end of input where a value was expected");
        }
        if self.rest().starts_with("</") {
            let name = self.parse_end_tag()?;
            return self.syntax(format!("unexpected </{name}> where a value was expected"));
        }
        if !self.rest().starts_with('<') {
            return self.syntax("expected a plist value element");
        }
        let tag = self.parse_start_tag()?;
        self.parse_element(&tag)
    }

    fn parse_element(&mut self, tag: &StartTag) -> Result<PlistValue, PlistError> {
        match tag.name.as_str() {
            "dict" => self.parse_dict(tag),
            "array" => self.parse_array(tag),
            "string" => Ok(PlistValue::String(self.parse_text(tag)?)),
            "integer" => {
                let text = self.parse_text(tag)?;
                parse_integer_value(&text)
            }
            "real" => {
                let text = self.parse_text(tag)?;
                parse_real_value(&text)
            }
            "true" => {
                let _ = self.parse_text(tag)?;
                Ok(PlistValue::Bool(true))
            }
            "false" => {
                let _ = self.parse_text(tag)?;
                Ok(PlistValue::Bool(false))
            }
            "data" => {
                let text = self.parse_text(tag)?;
                Ok(PlistValue::Data(decode_base64(&text)?))
            }
            "date" => {
                let text = self.parse_text(tag)?;
                let trimmed = text.trim();
                validate_date(trimmed)?;
                Ok(PlistValue::Date(trimmed.to_owned()))
            }
            "key" => self.syntax("unexpected <key> outside <dict>"),
            "plist" => self.syntax("unexpected nested <plist>"),
            other => Err(PlistError::UnsupportedTag(other.to_owned())),
        }
    }

    fn parse_text(&mut self, tag: &StartTag) -> Result<String, PlistError> {
        if tag.self_closing {
            return Ok(String::new());
        }
        let mut out = String::new();
        loop {
            if self.is_eof() {
                return self.syntax(format!("unterminated <{}>", tag.name));
            }
            if self.rest().starts_with("</") {
                let end = self.parse_end_tag()?;
                if end != tag.name.as_str() {
                    return self.syntax(format!("mismatched </{end}> for <{}>", tag.name));
                }
                return Ok(out);
            }
            if self.rest().starts_with("<!--") {
                self.skip_comment()?;
            } else if self.rest().starts_with("<![CDATA[") {
                let cdata = self.parse_cdata()?;
                out.push_str(cdata);
            } else if self.rest().starts_with("<?") {
                self.skip_pi()?;
            } else if self.rest().starts_with('<') {
                return self.syntax(format!("unexpected element inside <{}>", tag.name));
            } else {
                let text_start = self.pos;
                match self.rest().find('<') {
                    Some(offset) => self.pos += offset,
                    None => self.pos = self.src.len(),
                }
                let raw = &self.src[text_start..self.pos];
                out.push_str(&unescape_xml(raw)?);
            }
        }
    }

    fn parse_dict(&mut self, tag: &StartTag) -> Result<PlistValue, PlistError> {
        if tag.self_closing {
            return Ok(PlistValue::Dict(BTreeMap::new()));
        }
        let mut map = BTreeMap::new();
        loop {
            self.skip_misc()?;
            if self.is_eof() {
                return self.syntax("unterminated <dict>");
            }
            if self.rest().starts_with("</") {
                let end = self.parse_end_tag()?;
                if end != "dict" {
                    return self.syntax(format!("mismatched </{end}> for <dict>"));
                }
                return Ok(PlistValue::Dict(map));
            }
            if !self.rest().starts_with('<') {
                return self.syntax("unexpected text content inside <dict>");
            }
            let key_tag = self.parse_start_tag()?;
            if key_tag.name.as_str() != "key" {
                return self.syntax(format!("expected <key> in <dict>, got <{}>", key_tag.name));
            }
            let key = self.parse_text(&key_tag)?;
            let value = self.parse_next_value()?;
            map.insert(key, value);
        }
    }

    fn parse_array(&mut self, tag: &StartTag) -> Result<PlistValue, PlistError> {
        if tag.self_closing {
            return Ok(PlistValue::Array(Vec::new()));
        }
        let mut items = Vec::new();
        loop {
            self.skip_misc()?;
            if self.is_eof() {
                return self.syntax("unterminated <array>");
            }
            if self.rest().starts_with("</") {
                let end = self.parse_end_tag()?;
                if end != "array" {
                    return self.syntax(format!("mismatched </{end}> for <array>"));
                }
                return Ok(PlistValue::Array(items));
            }
            items.push(self.parse_next_value()?);
        }
    }
}

fn starts_with_ascii_ci(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn parse_integer_value(raw: &str) -> Result<PlistValue, PlistError> {
    let text = raw.trim();
    let invalid = || PlistError::InvalidInteger(text.to_owned());
    if text.is_empty() {
        return Err(invalid());
    }
    let (negative, digits) = match text.as_bytes()[0] {
        b'-' => (true, &text[1..]),
        b'+' => (false, &text[1..]),
        _ => (false, text),
    };
    if digits.is_empty() {
        return Err(invalid());
    }
    let (radix, digits): (u32, &str) = if let Some(rest) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        (16, rest)
    } else if let Some(rest) = digits
        .strip_prefix("0b")
        .or_else(|| digits.strip_prefix("0B"))
    {
        (2, rest)
    } else if let Some(rest) = digits
        .strip_prefix("0o")
        .or_else(|| digits.strip_prefix("0O"))
    {
        (8, rest)
    } else {
        (10, digits)
    };
    if digits.is_empty() {
        return Err(invalid());
    }
    let valid_digit = |byte: u8| match radix {
        16 => byte.is_ascii_hexdigit(),
        10 => byte.is_ascii_digit(),
        8 => (b'0'..=b'7').contains(&byte),
        2 => byte == b'0' || byte == b'1',
        _ => false,
    };
    if !digits.bytes().all(valid_digit) {
        return Err(invalid());
    }
    let magnitude = u64::from_str_radix(digits, radix).map_err(|_| invalid())?;
    if negative {
        if magnitude == (1u64 << 63) {
            Ok(PlistValue::Integer(i64::MIN))
        } else if magnitude <= i64::MAX as u64 {
            Ok(PlistValue::Integer(-(magnitude as i64)))
        } else {
            Err(invalid())
        }
    } else if magnitude <= i64::MAX as u64 {
        Ok(PlistValue::Integer(magnitude as i64))
    } else {
        Ok(PlistValue::Unsigned(magnitude))
    }
}

fn parse_real_value(raw: &str) -> Result<PlistValue, PlistError> {
    let text = raw.trim();
    match text.parse::<f64>() {
        Ok(value) => Ok(PlistValue::Real(value)),
        Err(_) => Err(PlistError::InvalidReal(text.to_owned())),
    }
}

fn decode_base64(raw: &str) -> Result<Vec<u8>, PlistError> {
    let compact: String = raw
        .chars()
        .filter(|ch| !matches!(ch, ' ' | '\t' | '\r' | '\n'))
        .collect();
    if compact.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(bytes) = STANDARD.decode(compact.as_bytes()) {
        return Ok(bytes);
    }
    let unpadded = compact.trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(unpadded.as_bytes())
        .map_err(|err| PlistError::InvalidBase64(err.to_string()))
}

fn validate_date(text: &str) -> Result<(), PlistError> {
    let invalid = || PlistError::InvalidDate(text.to_owned());
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return Err(invalid());
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(invalid());
    }
    let year = digits_u32(&bytes[0..4]).ok_or_else(invalid)?;
    let month = digits_u32(&bytes[5..7]).ok_or_else(invalid)?;
    let day = digits_u32(&bytes[8..10]).ok_or_else(invalid)?;
    let hour = digits_u32(&bytes[11..13]).ok_or_else(invalid)?;
    let minute = digits_u32(&bytes[14..16]).ok_or_else(invalid)?;
    let second = digits_u32(&bytes[17..19]).ok_or_else(invalid)?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(invalid());
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return Err(invalid()),
    };
    if day == 0 || day > max_day {
        return Err(invalid());
    }
    let mut offset = 19;
    if bytes.get(offset) == Some(&b'.') || bytes.get(offset) == Some(&b',') {
        offset += 1;
        let fraction_start = offset;
        while bytes.get(offset).is_some_and(|byte| byte.is_ascii_digit()) {
            offset += 1;
        }
        if offset == fraction_start {
            return Err(invalid());
        }
    }
    match bytes.get(offset).copied() {
        Some(b'Z') if offset + 1 == bytes.len() => Ok(()),
        Some(b'+') | Some(b'-') => {
            if bytes.len() != offset + 6 || bytes[offset + 3] != b':' {
                return Err(invalid());
            }
            let offset_hour = digits_u32(&bytes[offset + 1..offset + 3]).ok_or_else(invalid)?;
            let offset_minute = digits_u32(&bytes[offset + 4..offset + 6]).ok_or_else(invalid)?;
            if offset_hour > 23 || offset_minute > 59 {
                return Err(invalid());
            }
            Ok(())
        }
        _ => Err(invalid()),
    }
}

fn digits_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut value = 0u32;
    for &byte in bytes {
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
    }
    Some(value)
}

fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn unescape_xml(raw: &str) -> Result<String, PlistError> {
    if !raw.contains('&') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let decoded = match after.find(';') {
            Some(semi) => decode_entity(&after[..semi])?,
            None => None,
        };
        match decoded {
            Some((ch, consumed)) => {
                out.push(ch);
                rest = &after[consumed..];
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

fn decode_entity(entity: &str) -> Result<Option<(char, usize)>, PlistError> {
    let simple = match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => None,
    };
    if let Some(ch) = simple {
        return Ok(Some((ch, entity.len() + 1)));
    }
    let code = if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        if hex.is_empty() || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(PlistError::Syntax(format!(
                "invalid numeric XML entity &{entity};"
            )));
        }
        u32::from_str_radix(hex, 16)
            .map_err(|_| PlistError::Syntax(format!("invalid numeric XML entity &{entity};")))?
    } else if let Some(decimal) = entity.strip_prefix('#') {
        if decimal.is_empty() || !decimal.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(PlistError::Syntax(format!(
                "invalid numeric XML entity &{entity};"
            )));
        }
        decimal
            .parse::<u32>()
            .map_err(|_| PlistError::Syntax(format!("invalid numeric XML entity &{entity};")))?
    } else {
        return Ok(None);
    };
    match char::from_u32(code) {
        Some(ch) => Ok(Some((ch, entity.len() + 1))),
        None => Err(PlistError::Syntax(format!(
            "invalid XML character reference &{entity};"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(text: &str) -> PlistValue {
        PlistValue::String(text.to_owned())
    }

    fn dict(pairs: Vec<(&str, PlistValue)>) -> PlistValue {
        PlistValue::Dict(
            pairs
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    fn parse_error(xml: &str) -> PlistError {
        match parse_xml(xml) {
            Ok(value) => panic!("expected error for {xml:?}, got {value:?}"),
            Err(err) => err,
        }
    }

    #[test]
    fn round_trips_reference_document_with_nested_values() {
        let nested = dict(vec![("x", s("y"))]);
        let mut root = BTreeMap::new();
        root.insert("appleId".to_owned(), s("user@example.com"));
        root.insert("attempt".to_owned(), s("1"));
        root.insert("boolTrue".to_owned(), PlistValue::Bool(true));
        root.insert("boolFalse".to_owned(), PlistValue::Bool(false));
        root.insert("intVal".to_owned(), PlistValue::Integer(-22947));
        root.insert(
            "unsignedVal".to_owned(),
            PlistValue::Unsigned(18446744073709551615),
        );
        root.insert("realVal".to_owned(), PlistValue::Real(3.14));
        root.insert(
            "kbsync".to_owned(),
            PlistValue::Data(vec![0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]),
        );
        root.insert(
            "dateVal".to_owned(),
            PlistValue::Date("2026-12-06T12:34:56Z".to_owned()),
        );
        root.insert("emptyDict".to_owned(), PlistValue::Dict(BTreeMap::new()));
        root.insert("emptyArray".to_owned(), PlistValue::Array(Vec::new()));
        root.insert(
            "nestedArray".to_owned(),
            PlistValue::Array(vec![s("a"), PlistValue::Integer(42), nested]),
        );
        root.insert("xmlEscapeTest".to_owned(), s("a < b & c > d \"q\" 'a'"));
        let value = PlistValue::Dict(root);

        let xml = encode_xml(&value);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert!(xml.contains(
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
        ));
        assert!(xml.contains("<key>xmlEscapeTest</key>"));
        assert!(xml.contains("a &lt; b &amp; c &gt; d &quot;q&quot; &apos;a&apos;"));

        let decoded = parse_xml(&xml).expect("round-trip parse");
        assert_eq!(decoded, value);
        assert_eq!(decoded.get_str("appleId"), Some("user@example.com"));
        assert_eq!(decoded.get("intVal").and_then(|v| v.as_i64()), Some(-22947));
        assert_eq!(
            decoded.get("unsignedVal").and_then(|v| v.as_u64()),
            Some(u64::MAX)
        );
        assert_eq!(
            decoded.get("boolTrue").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            decoded.get("kbsync").and_then(|v| v.as_data()),
            Some([0x00, 0x04, 0xde, 0xad, 0xbe, 0xef].as_slice())
        );
    }

    #[test]
    fn encoder_matches_reference_layout_and_sorts_keys() {
        let inner = dict(vec![("b", PlistValue::Integer(2))]);
        let root = dict(vec![
            (
                "items",
                PlistValue::Array(vec![PlistValue::Integer(1), s("two")]),
            ),
            ("b", s("x")),
            ("inner", inner),
            ("a", PlistValue::Bool(true)),
        ]);
        let xml = encode_xml(&root);
        let expected = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "\t<key>a</key>\n",
            "\t<true/>\n",
            "\t<key>b</key>\n",
            "\t<string>x</string>\n",
            "\t<key>inner</key>\n",
            "\t<dict>\n",
            "\t\t<key>b</key>\n",
            "\t\t<integer>2</integer>\n",
            "\t</dict>\n",
            "\t<key>items</key>\n",
            "\t<array>\n",
            "\t\t<integer>1</integer>\n",
            "\t\t<string>two</string>\n",
            "\t</array>\n",
            "</dict>\n",
            "</plist>\n",
        );
        assert_eq!(xml, expected);
        assert_eq!(parse_xml(&xml).expect("parse"), root);
    }

    #[test]
    fn encoder_wraps_long_data_at_76_columns_and_round_trips() {
        let bytes: Vec<u8> = (0..100u8).collect();
        let value = dict(vec![("blob", PlistValue::Data(bytes.clone()))]);
        let xml = encode_xml(&value);
        let lines: Vec<&str> = xml.lines().collect();
        let data_index = lines
            .iter()
            .position(|line| line.trim() == "<data>")
            .expect("<data> line");
        assert_eq!(lines[data_index + 1].len(), 1 + 76);
        assert_eq!(lines[data_index + 2].len(), 1 + (136 - 76));
        assert_eq!(lines[data_index + 3], "\t</data>");
        let decoded = parse_xml(&xml).expect("parse");
        assert_eq!(
            decoded.get("blob").and_then(|v| v.as_data()),
            Some(bytes.as_slice())
        );
    }

    #[test]
    fn parses_preamble_comments_entities_cdata_and_self_closing_tags() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- leading comment -->
<plist version="1.0">
  <dict>
    <!-- inside comment -->
    <key>s</key><string>Tom &amp; Jerry &lt;3 &quot;quoted&quot; &apos;ok&apos; &#65;&#x42;&#x1F600;</string>
    <key>a&amp;b</key><string>keyed</string>
    <key>loose</key><string>a & b &bogus; c</string>
    <key>cdata</key><string><![CDATA[<raw> & &#65;]]></string>
    <key>comment</key><string>x<!-- ignored -->y</string>
    <key>empty</key><string/>
    <key>t</key><true/>
    <key>f</key><false></false>
    <key>u</key><integer>18446744073709551615</integer>
    <key>neg</key><integer>-9223372036854775808</integer>
    <key>hex</key><integer>0x2a</integer>
    <key>arr</key><array/>
    <key>d</key><dict/>
    <key>data</key><data>aGVsbG8=</data>
    <key>date</key><date> 2026-12-06T12:34:56Z </date>
  </dict>
</plist>
"#;
        let value = parse_xml(xml).expect("parse");
        assert_eq!(
            value.get_str("s"),
            Some("Tom & Jerry <3 \"quoted\" 'ok' AB\u{1F600}")
        );
        assert_eq!(value.get_str("a&b"), Some("keyed"));
        assert_eq!(value.get_str("loose"), Some("a & b &bogus; c"));
        assert_eq!(value.get_str("cdata"), Some("<raw> & &#65;"));
        assert_eq!(value.get_str("comment"), Some("xy"));
        assert_eq!(value.get_str("empty"), Some(""));
        assert_eq!(value.get("t").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(value.get("f").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(
            value.get("u"),
            Some(&PlistValue::Unsigned(18446744073709551615))
        );
        assert_eq!(value.get("neg").and_then(|v| v.as_i64()), Some(i64::MIN));
        assert_eq!(value.get("hex").and_then(|v| v.as_i64()), Some(42));
        assert_eq!(value.get("arr"), Some(&PlistValue::Array(Vec::new())));
        assert_eq!(value.get("d"), Some(&PlistValue::Dict(BTreeMap::new())));
        assert_eq!(
            value.get("data").and_then(|v| v.as_data()),
            Some(b"hello".as_slice())
        );
        assert_eq!(value.get_str("date"), None);
        assert_eq!(
            value.get("date").and_then(|v| v.as_date()),
            Some("2026-12-06T12:34:56Z")
        );
    }

    #[test]
    fn parses_data_whitespace_unpadded_and_empty_variants() {
        let xml = "<plist><dict>\
            <key>hello</key><data>aGVsbG8=</data>\
            <key>wrapped</key><data>\n\t aGVs\n bG8= \n</data>\
            <key>unpadded</key><data>aGVsbG8</data>\
            <key>empty</key><data></data>\
            <key>self</key><data/>\
        </dict></plist>";
        let value = parse_xml(xml).expect("parse");
        assert_eq!(
            value.get("hello").and_then(|v| v.as_data()),
            Some(b"hello".as_slice())
        );
        assert_eq!(
            value.get("wrapped").and_then(|v| v.as_data()),
            Some(b"hello".as_slice())
        );
        assert_eq!(
            value.get("unpadded").and_then(|v| v.as_data()),
            Some(b"hello".as_slice())
        );
        assert_eq!(value.get("empty").and_then(|v| v.as_data()), Some(&[][..]));
        assert_eq!(value.get("self").and_then(|v| v.as_data()), Some(&[][..]));
    }

    #[test]
    fn parses_direct_root_elements_and_attributes() {
        let direct = parse_xml("<dict><key>a</key><string>b</string></dict>").expect("direct");
        assert_eq!(direct.get_str("a"), Some("b"));

        let with_attrs =
            parse_xml("<plist version=\"1.0\" note=\"a > b\"><string>ok</string></plist>")
                .expect("attrs");
        assert_eq!(with_attrs, s("ok"));

        let with_doctype_subset = parse_xml(
            "<!DOCTYPE plist [ <!ELEMENT plist ANY> ]>\n<plist><integer>7</integer></plist>",
        )
        .expect("doctype subset");
        assert_eq!(with_doctype_subset, PlistValue::Integer(7));
    }

    #[test]
    fn parses_integer_signed_unsigned_and_prefixed_forms() {
        let cases: &[(&str, PlistValue)] = &[
            ("42", PlistValue::Integer(42)),
            ("+42", PlistValue::Integer(42)),
            ("-42", PlistValue::Integer(-42)),
            ("0", PlistValue::Integer(0)),
            ("-0", PlistValue::Integer(0)),
            ("9223372036854775807", PlistValue::Integer(i64::MAX)),
            (
                "9223372036854775808",
                PlistValue::Unsigned(9223372036854775808),
            ),
            ("18446744073709551615", PlistValue::Unsigned(u64::MAX)),
            ("-9223372036854775808", PlistValue::Integer(i64::MIN)),
            ("0x2a", PlistValue::Integer(42)),
            ("-0X2A", PlistValue::Integer(-42)),
            ("0b101", PlistValue::Integer(5)),
            ("0o17", PlistValue::Integer(15)),
        ];
        for (raw, expected) in cases {
            let xml = format!("<plist><integer>{raw}</integer></plist>");
            let value = parse_xml(&xml).unwrap_or_else(|err| panic!("{raw}: {err}"));
            assert_eq!(&value, expected, "raw integer {raw}");
        }
    }

    #[test]
    fn parses_valid_dates() {
        let xml = "<plist><dict>\
            <key>z</key><date>2026-12-06T12:34:56Z</date>\
            <key>frac</key><date>2026-12-06T12:34:56.123Z</date>\
            <key>comma</key><date>2026-12-06T12:34:56,5Z</date>\
            <key>off</key><date>2026-12-06T21:34:56+09:00</date>\
            <key>neg_off</key><date>2026-12-06T01:34:56-05:30</date>\
            <key>leap</key><date>2024-02-29T00:00:00Z</date>\
            <key>self</key><date>2026-12-06T12:34:56Z</date></dict></plist>";
        let value = parse_xml(xml).expect("parse");
        assert_eq!(
            value.get("z"),
            Some(&PlistValue::Date("2026-12-06T12:34:56Z".into()))
        );
        assert_eq!(
            value.get("frac"),
            Some(&PlistValue::Date("2026-12-06T12:34:56.123Z".into()))
        );
        assert_eq!(
            value.get("comma"),
            Some(&PlistValue::Date("2026-12-06T12:34:56,5Z".into()))
        );
        assert_eq!(
            value.get("off"),
            Some(&PlistValue::Date("2026-12-06T21:34:56+09:00".into()))
        );
        assert_eq!(
            value.get("neg_off"),
            Some(&PlistValue::Date("2026-12-06T01:34:56-05:30".into()))
        );
        assert_eq!(
            value.get("leap"),
            Some(&PlistValue::Date("2024-02-29T00:00:00Z".into()))
        );
    }

    #[test]
    fn rejects_malformed_documents_without_panicking() {
        assert_eq!(parse_xml(""), Err(PlistError::EmptyDocument));
        assert_eq!(parse_xml("   \n\t "), Err(PlistError::EmptyDocument));
        assert_eq!(
            parse_xml("<!-- comment only -->"),
            Err(PlistError::EmptyDocument)
        );

        assert!(matches!(
            parse_error("<plist></plist>"),
            PlistError::Syntax(_)
        ));
        assert!(matches!(parse_error("<plist/>"), PlistError::Syntax(_)));
        assert!(matches!(
            parse_error("<plist><dict><key>a</key></dict></plist>"),
            PlistError::Syntax(_)
        ));
        assert!(matches!(
            parse_error("<plist><dict><string>x</string></dict></plist>"),
            PlistError::Syntax(_)
        ));
        assert!(matches!(
            parse_error("<plist><array><string>a</string></array>"),
            PlistError::Syntax(_)
        ));
        assert!(matches!(
            parse_error("<plist><dict><key>a</key><string>x</dict></plist>"),
            PlistError::Syntax(_)
        ));
        assert!(matches!(
            parse_error("<plist><dict/></plist>junk"),
            PlistError::Syntax(_)
        ));
        assert!(matches!(parse_error("not xml"), PlistError::Syntax(_)));
        assert!(matches!(
            parse_error("<plist><!-- unterminated"),
            PlistError::Syntax(_)
        ));
        assert!(matches!(
            parse_error("<plist><dict><key>&#xZZ;</key><string>x</string></dict></plist>"),
            PlistError::Syntax(_)
        ));
        assert!(matches!(
            parse_error("<plist><dict><key>&#x110000;</key><string>x</string></dict></plist>"),
            PlistError::Syntax(_)
        ));
        assert_eq!(
            parse_error("<plist><foo/></plist>"),
            PlistError::UnsupportedTag("foo".to_owned())
        );
        assert_eq!(
            parse_error("<plist><dict><key>a</key><integer>nope</integer></dict></plist>"),
            PlistError::InvalidInteger("nope".to_owned())
        );
        assert_eq!(
            parse_error(
                "<plist><dict><key>a</key><integer>18446744073709551616</integer></dict></plist>"
            ),
            PlistError::InvalidInteger("18446744073709551616".to_owned())
        );
        assert_eq!(
            parse_error(
                "<plist><dict><key>a</key><integer>-9223372036854775809</integer></dict></plist>"
            ),
            PlistError::InvalidInteger("-9223372036854775809".to_owned())
        );
        assert_eq!(
            parse_error("<plist><dict><key>a</key><integer>+-1</integer></dict></plist>"),
            PlistError::InvalidInteger("+-1".to_owned())
        );
        assert_eq!(
            parse_error("<plist><dict><key>a</key><real>nope</real></dict></plist>"),
            PlistError::InvalidReal("nope".to_owned())
        );
        assert!(matches!(
            parse_error("<plist><dict><key>a</key><data>!!!</data></dict></plist>"),
            PlistError::InvalidBase64(_)
        ));
        assert_eq!(
            parse_error("<plist><dict><key>a</key><date>bad</date></dict></plist>"),
            PlistError::InvalidDate("bad".to_owned())
        );
        assert_eq!(
            parse_error(
                "<plist><dict><key>a</key><date>2026-02-30T00:00:00Z</date></dict></plist>"
            ),
            PlistError::InvalidDate("2026-02-30T00:00:00Z".to_owned())
        );
        assert_eq!(
            parse_error(
                "<plist><dict><key>a</key><date>2026-01-01T00:00:00+25:00</date></dict></plist>"
            ),
            PlistError::InvalidDate("2026-01-01T00:00:00+25:00".to_owned())
        );
        assert_eq!(
            parse_error("<plist><dict><key>a</key><date/></dict></plist>"),
            PlistError::InvalidDate(String::new())
        );
        assert_eq!(
            parse_error("<plist><dict><key>a</key><integer/></dict></plist>"),
            PlistError::InvalidInteger(String::new())
        );
    }

    #[test]
    fn decodes_json_objects_arrays_and_scalars() {
        let json = r#"{
            "a": "b",
            "n": 42,
            "big": 18446744073709551615,
            "neg": -5,
            "f": 3.5,
            "flag": true,
            "arr": [1, "x", null],
            "obj": {"k": "v"}
        }"#;
        let value = decode_json_or_plist(json).expect("JSON object");
        assert_eq!(value.get_str("a"), Some("b"));
        assert_eq!(value.get("n"), Some(&PlistValue::Integer(42)));
        assert_eq!(value.get_u64("n"), Some(42));
        assert_eq!(value.get("big"), Some(&PlistValue::Unsigned(u64::MAX)));
        assert_eq!(value.get("neg").and_then(|v| v.as_i64()), Some(-5));
        assert_eq!(value.get("f").and_then(|v| v.as_f64()), Some(3.5));
        assert_eq!(value.get_bool("flag"), Some(true));
        let arr = value.get("arr").and_then(|v| v.as_array()).expect("arr");
        assert_eq!(
            arr,
            &[
                PlistValue::Integer(1),
                PlistValue::String("x".to_owned()),
                PlistValue::String(String::new())
            ]
        );
        assert_eq!(value.get("obj").and_then(|v| v.get_str("k")), Some("v"));
        assert_eq!(value.get("obj"), Some(&dict(vec![("k", s("v"))])));

        assert_eq!(
            decode_json_or_plist("\"hello\"").expect("string"),
            s("hello")
        );
        assert_eq!(
            decode_json_or_plist(" 42 ").expect("number"),
            PlistValue::Integer(42)
        );
        assert_eq!(
            decode_json_or_plist("9223372036854775808").expect("big number"),
            PlistValue::Unsigned(9223372036854775808)
        );
        assert_eq!(
            decode_json_or_plist("true").expect("bool"),
            PlistValue::Bool(true)
        );
        assert_eq!(
            decode_json_or_plist("null").expect("null"),
            PlistValue::String(String::new())
        );
        assert_eq!(
            decode_json_or_plist("[1, 2]").expect("array"),
            PlistValue::Array(vec![PlistValue::Integer(1), PlistValue::Integer(2)])
        );
    }

    #[test]
    fn decode_json_or_plist_detects_xml_json_bom_and_errors() {
        let xml = r#"<?xml version="1.0"?><plist version="1.0"><dict><key>ok</key><true/></dict></plist>"#;
        assert_eq!(
            decode_json_or_plist(xml).expect("xml").get_bool("ok"),
            Some(true)
        );
        assert_eq!(
            decode_json_or_plist(&format!(" \n\t{xml}"))
                .expect("trimmed xml")
                .get_bool("ok"),
            Some(true)
        );
        assert_eq!(
            decode_json_or_plist(&format!("\u{feff}{xml}"))
                .expect("bom xml")
                .get_bool("ok"),
            Some(true)
        );
        assert_eq!(
            decode_json_or_plist("\u{feff}{\"ok\":true}")
                .expect("bom json")
                .get_bool("ok"),
            Some(true)
        );
        assert_eq!(
            decode_json_or_plist(" \n {\"ok\":true} ")
                .expect("trimmed json")
                .get_bool("ok"),
            Some(true)
        );

        assert!(matches!(
            decode_json_or_plist(""),
            Err(PlistError::EmptyDocument)
        ));
        assert!(matches!(
            decode_json_or_plist("  \n\t "),
            Err(PlistError::EmptyDocument)
        ));
        assert!(matches!(
            decode_json_or_plist("{bad json"),
            Err(PlistError::Json(_))
        ));
        assert!(matches!(
            decode_json_or_plist("<plist><dict></plist>"),
            Err(PlistError::Syntax(_))
        ));
    }

    #[test]
    fn value_accessors_convert_and_reject_mismatches() {
        let obj = dict(vec![
            ("s", s("text")),
            ("n", PlistValue::Integer(42)),
            ("neg", PlistValue::Integer(-7)),
            ("u", PlistValue::Unsigned(7)),
            ("big", PlistValue::Unsigned(u64::MAX)),
            ("bot", PlistValue::Integer(i64::MIN)),
            ("r", PlistValue::Real(1.5)),
            ("b", PlistValue::Bool(true)),
            ("d", PlistValue::Data(vec![1, 2, 3])),
            ("date", PlistValue::Date("2026-12-06T12:34:56Z".to_owned())),
            ("arr", PlistValue::Array(vec![PlistValue::Integer(1)])),
            ("sub", dict(vec![("k", s("v"))])),
        ]);
        assert_eq!(obj.get_str("s"), Some("text"));
        assert_eq!(obj.get_u64("n"), Some(42));
        assert_eq!(obj.get_u64("neg"), None);
        assert_eq!(obj.get("neg").and_then(|v| v.as_i64()), Some(-7));
        assert_eq!(obj.get("u").and_then(|v| v.as_u64()), Some(7));
        assert_eq!(obj.get("u").and_then(|v| v.as_i64()), Some(7));
        assert_eq!(obj.get("big").and_then(|v| v.as_u64()), Some(u64::MAX));
        assert_eq!(obj.get("big").and_then(|v| v.as_i64()), None);
        assert_eq!(obj.get("bot").and_then(|v| v.as_i64()), Some(i64::MIN));
        assert_eq!(obj.get("bot").and_then(|v| v.as_u64()), None);
        assert_eq!(obj.get("n").and_then(|v| v.as_f64()), Some(42.0));
        assert_eq!(obj.get("u").and_then(|v| v.as_f64()), Some(7.0));
        assert_eq!(obj.get("r").and_then(|v| v.as_f64()), Some(1.5));
        assert_eq!(obj.get_bool("b"), Some(true));
        assert_eq!(
            obj.get("d").and_then(|v| v.as_data()),
            Some([1u8, 2, 3].as_slice())
        );
        assert_eq!(
            obj.get("date").and_then(|v| v.as_date()),
            Some("2026-12-06T12:34:56Z")
        );
        assert_eq!(
            obj.get("arr").and_then(|v| v.as_array()).map(|a| a.len()),
            Some(1)
        );
        assert!(obj.get("sub").and_then(|v| v.as_dict()).is_some());
        assert_eq!(obj.get("sub").and_then(|v| v.get_str("k")), Some("v"));
        assert_eq!(obj.get("missing"), None);

        let text = s("x");
        assert_eq!(text.as_dict(), None);
        assert_eq!(text.as_str(), Some("x"));
        assert_eq!(text.as_u64(), None);
        assert_eq!(text.as_i64(), None);
        assert_eq!(text.as_f64(), None);
        assert_eq!(text.as_data(), None);
        assert_eq!(text.as_date(), None);
        assert_eq!(text.as_bool(), None);
        assert_eq!(text.as_array(), None);
        assert_eq!(text.get("k"), None);
        assert_eq!(PlistValue::Bool(false).as_dict(), None);
        assert_eq!(PlistValue::Bool(false).as_str(), None);
        assert_eq!(PlistValue::Bool(false).as_bool(), Some(false));
    }

    #[test]
    fn from_conversions_build_expected_values() {
        assert_eq!(PlistValue::from(true), PlistValue::Bool(true));
        assert_eq!(PlistValue::from(-3i64), PlistValue::Integer(-3));
        assert_eq!(PlistValue::from(3u64), PlistValue::Unsigned(3));
        assert_eq!(PlistValue::from(1.25f64), PlistValue::Real(1.25));
        assert_eq!(PlistValue::from("hi"), s("hi"));
        assert_eq!(PlistValue::from(String::from("hi")), s("hi"));
        assert_eq!(PlistValue::from(vec![1u8, 2]), PlistValue::Data(vec![1, 2]));
        assert_eq!(
            PlistValue::from(vec![PlistValue::Bool(true)]),
            PlistValue::Array(vec![PlistValue::Bool(true)])
        );
        let mut map = BTreeMap::new();
        map.insert("k".to_owned(), s("v"));
        assert_eq!(PlistValue::from(map.clone()), PlistValue::Dict(map));
    }

    #[test]
    fn encodes_non_finite_reals_and_round_trips_them() {
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let xml = encode_xml(&PlistValue::Real(value));
            let decoded = parse_xml(&xml).expect("parse real");
            match decoded {
                PlistValue::Real(parsed) => {
                    if value.is_nan() {
                        assert!(parsed.is_nan());
                    } else {
                        assert_eq!(parsed, value);
                    }
                }
                other => panic!("expected Real, got {other:?}"),
            }
        }
    }
}
