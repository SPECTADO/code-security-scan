//! A strict reader of the small TOML subset used by the repository data files of the setup
//! wizard (`crates/core/data/model_catalogue.toml`, `agent_roles.toml`; `docs/design/stage2.md`
//! § 30.5, § 30.6).
//!
//! The files are product data compiled into the binaries (never read at run time from anywhere
//! else), so the reader only needs what they use and refuses everything else loudly: tables
//! `[name]`, arrays of tables `[[name]]`, a sub-table of the last element of an array of tables
//! (`[model.prices]`), `key = value` with bare keys, basic strings `"..."` (escapes `\" \\ \n \t
//! \uXXXX`), literal strings `'...'`, integers (optional sign and `_` separators), booleans and
//! arrays of those values (which may span lines and end with a comma), and `#` comments. No
//! floats, dates, inline tables, dotted keys or multi-line strings. The result is a JSON value
//! (objects and arrays), which the callers deserialise with serde.
//!
//! `app-core` does not depend on the `toml` crate; this reader keeps it that way (§ 30.16).

use serde_json::{Map, Value};

/// A parse error with its line number (1-based).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {problem}")]
pub struct TomlError {
    pub line: usize,
    pub problem: String,
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    line: usize,
}

/// Where the following `key = value` lines go.
#[derive(Clone)]
enum Target {
    Root,
    /// `[name]`.
    Table(String),
    /// Last element of the array of tables `[[name]]`.
    ArrayLast(String),
    /// `[array.sub]`: sub-table `sub` of the last element of the array of tables `array`.
    ArraySub(String, String),
}

impl<'a> Parser<'a> {
    fn err<T>(&self, problem: impl Into<String>) -> Result<T, TomlError> {
        Err(TomlError {
            line: self.line,
            problem: problem.into(),
        })
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        if c == b'\n' {
            self.line += 1;
        }
        Some(c)
    }

    /// Blanks and tabs only.
    fn skip_blanks(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }

    fn skip_comment(&mut self) {
        if self.peek() == Some(b'#') {
            while !matches!(self.peek(), None | Some(b'\n')) {
                self.i += 1;
            }
        }
    }

    /// Blanks, comments and line ends.
    fn skip_space(&mut self) {
        loop {
            self.skip_blanks();
            self.skip_comment();
            match self.peek() {
                Some(b'\n') => {
                    self.bump();
                }
                Some(b'\r') if self.s.get(self.i + 1) == Some(&b'\n') => {
                    self.i += 1;
                }
                _ => return,
            }
        }
    }

    /// The rest of the line must be blank or a comment.
    fn end_of_line(&mut self) -> Result<(), TomlError> {
        self.skip_blanks();
        self.skip_comment();
        if self.peek() == Some(b'\r') {
            self.i += 1;
        }
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.bump();
                Ok(())
            }
            Some(_) => self.err("unexpected text after the value"),
        }
    }

    fn bare_key(&mut self) -> Result<String, TomlError> {
        let start = self.i;
        while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        {
            self.i += 1;
        }
        if self.i == start {
            return self.err("expected a bare key");
        }
        Ok(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }

    fn header(&mut self) -> Result<Target, TomlError> {
        self.bump(); // '['
        let array = self.peek() == Some(b'[');
        if array {
            self.bump();
        }
        self.skip_blanks();
        let first = self.bare_key()?;
        let second = if self.peek() == Some(b'.') {
            self.bump();
            Some(self.bare_key()?)
        } else {
            None
        };
        self.skip_blanks();
        for _ in 0..(if array { 2 } else { 1 }) {
            if self.bump() != Some(b']') {
                return self.err("table header not closed");
            }
        }
        self.end_of_line()?;
        Ok(match (array, second) {
            (true, None) => Target::ArrayLast(first),
            (false, None) => Target::Table(first),
            (false, Some(sub)) => Target::ArraySub(first, sub),
            (true, Some(_)) => return self.err("nested arrays of tables are not supported"),
        })
    }

    fn hex4(&mut self) -> Result<char, TomlError> {
        let mut v = 0u32;
        for _ in 0..4 {
            let Some(c) = self.bump() else {
                return self.err("unterminated escape");
            };
            let d = (c as char).to_digit(16).ok_or_else(|| TomlError {
                line: self.line,
                problem: "invalid \\u escape".into(),
            })?;
            v = v * 16 + d;
        }
        char::from_u32(v).ok_or_else(|| TomlError {
            line: self.line,
            problem: "invalid \\u escape".into(),
        })
    }

    fn basic_string(&mut self) -> Result<String, TomlError> {
        self.bump(); // '"'
        let mut out = Vec::new();
        loop {
            match self.bump() {
                None | Some(b'\n') => return self.err("unterminated string"),
                Some(b'"') => break,
                Some(b'\\') => match self.bump() {
                    Some(b'"') => out.push(b'"'),
                    Some(b'\\') => out.push(b'\\'),
                    Some(b'n') => out.push(b'\n'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'u') => {
                        let c = self.hex4()?;
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    }
                    _ => return self.err("unsupported escape"),
                },
                Some(c) => out.push(c),
            }
        }
        String::from_utf8(out).or_else(|_| self.err("string is not UTF-8"))
    }

    fn literal_string(&mut self) -> Result<String, TomlError> {
        self.bump(); // '\''
        let start = self.i;
        loop {
            match self.peek() {
                None | Some(b'\n') => return self.err("unterminated string"),
                Some(b'\'') => break,
                Some(_) => self.i += 1,
            }
        }
        let s = String::from_utf8(self.s[start..self.i].to_vec())
            .or_else(|_| self.err("string is not UTF-8"))?;
        self.i += 1;
        Ok(s)
    }

    fn value(&mut self) -> Result<Value, TomlError> {
        match self.peek() {
            Some(b'"') => Ok(Value::String(self.basic_string()?)),
            Some(b'\'') => Ok(Value::String(self.literal_string()?)),
            Some(b'[') => {
                self.bump();
                let mut items = Vec::new();
                loop {
                    self.skip_space();
                    if self.peek() == Some(b']') {
                        self.bump();
                        break;
                    }
                    items.push(self.value()?);
                    self.skip_space();
                    match self.bump() {
                        Some(b',') => {}
                        Some(b']') => break,
                        _ => return self.err("expected ',' or ']' in an array"),
                    }
                }
                Ok(Value::Array(items))
            }
            Some(b't') | Some(b'f') => {
                let word = self.bare_key()?;
                match word.as_str() {
                    "true" => Ok(Value::Bool(true)),
                    "false" => Ok(Value::Bool(false)),
                    _ => self.err(format!("unsupported value {word:?}")),
                }
            }
            Some(c) if c == b'-' || c == b'+' || c.is_ascii_digit() => {
                let start = self.i;
                self.i += 1;
                while matches!(self.peek(), Some(c) if c.is_ascii_digit() || c == b'_') {
                    self.i += 1;
                }
                if matches!(self.peek(), Some(b'.' | b'e' | b'E' | b':' | b'-')) {
                    return self.err("only integers are supported");
                }
                let text: String = String::from_utf8_lossy(&self.s[start..self.i])
                    .chars()
                    .filter(|c| *c != '_')
                    .collect();
                text.parse::<i64>()
                    .map(Value::from)
                    .or_else(|_| self.err("invalid integer"))
            }
            _ => self.err("unsupported value"),
        }
    }
}

fn table_at<'m>(
    root: &'m mut Map<String, Value>,
    target: &Target,
    line: usize,
) -> Result<&'m mut Map<String, Value>, TomlError> {
    let err = |p: &str| TomlError {
        line,
        problem: p.into(),
    };
    match target {
        Target::Root => Ok(root),
        Target::Table(name) => root
            .get_mut(name)
            .and_then(Value::as_object_mut)
            .ok_or_else(|| err("table missing")),
        Target::ArrayLast(name) => root
            .get_mut(name)
            .and_then(Value::as_array_mut)
            .and_then(|a| a.last_mut())
            .and_then(Value::as_object_mut)
            .ok_or_else(|| err("array of tables missing")),
        Target::ArraySub(name, sub) => root
            .get_mut(name)
            .and_then(Value::as_array_mut)
            .and_then(|a| a.last_mut())
            .and_then(Value::as_object_mut)
            .and_then(|o| o.get_mut(sub))
            .and_then(Value::as_object_mut)
            .ok_or_else(|| err("sub-table missing")),
    }
}

/// Parses `text` into a JSON object.
pub fn parse(text: &str) -> Result<Value, TomlError> {
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        line: 1,
    };
    let mut root = Map::new();
    let mut target = Target::Root;
    loop {
        p.skip_space();
        let Some(c) = p.peek() else { break };
        if c == b'[' {
            let line = p.line;
            let t = p.header()?;
            match &t {
                Target::Table(name) => {
                    if root.contains_key(name) {
                        return Err(TomlError {
                            line,
                            problem: format!("table {name} defined twice"),
                        });
                    }
                    root.insert(name.clone(), Value::Object(Map::new()));
                }
                Target::ArrayLast(name) => {
                    let entry = root
                        .entry(name.clone())
                        .or_insert_with(|| Value::Array(Vec::new()));
                    let Some(a) = entry.as_array_mut() else {
                        return Err(TomlError {
                            line,
                            problem: format!("{name} is not an array of tables"),
                        });
                    };
                    a.push(Value::Object(Map::new()));
                }
                Target::ArraySub(name, sub) => {
                    let parent = table_at(&mut root, &Target::ArrayLast(name.clone()), line)?;
                    if parent.contains_key(sub) {
                        return Err(TomlError {
                            line,
                            problem: format!("table {name}.{sub} defined twice"),
                        });
                    }
                    parent.insert(sub.clone(), Value::Object(Map::new()));
                }
                Target::Root => {}
            }
            target = t;
            continue;
        }
        let line = p.line;
        let key = p.bare_key()?;
        p.skip_blanks();
        if p.bump() != Some(b'=') {
            return p.err("expected '='");
        }
        p.skip_blanks();
        let value = p.value()?;
        p.end_of_line()?;
        let table = table_at(&mut root, &target, line)?;
        if table.contains_key(&key) {
            return Err(TomlError {
                line,
                problem: format!("key {key} defined twice"),
            });
        }
        table.insert(key, value);
    }
    Ok(Value::Object(root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_the_subset() {
        let v = parse(
            r#"
# comment
version = "2026-12-20"   # trailing comment

[[family]]
id = "qwen"
open_weights = true

[[model]]
id = "a"
match = [
  "x*",   # first
  'y/z*',
]
context_tokens = 262_144

[model.prices]
input = 0
as_of = "2026-12-01"

[[model]]
id = "b\u00e1\"q"
match = []
"#,
        )
        .unwrap();
        assert_eq!(
            v,
            json!({
                "version": "2026-12-20",
                "family": [{"id": "qwen", "open_weights": true}],
                "model": [
                    {"id": "a", "match": ["x*", "y/z*"], "context_tokens": 262144,
                     "prices": {"input": 0, "as_of": "2026-12-01"}},
                    {"id": "bá\"q", "match": []}
                ]
            })
        );
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        for bad in [
            "x = 1.5",
            "x = 1979-05-27",
            "x = { a = 1 }",
            "a.b = 1",
            "x = \"open",
            "x = 1\nx = 2",
            "[t]\n[t]",
            "x = 1 y",
            "[[a.b]]",
            "x = nope",
            "[a.b]\nk = 1",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} parsed");
        }
    }
}
