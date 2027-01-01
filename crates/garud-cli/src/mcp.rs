//! Read-only Model Context Protocol server over stdio for `garud mcp`.
//!
//! It uses the same Named Pipe as the UI and CLI. Only read requests are
//! exposed: no kill, suspend, unlock, rule change, or enforcement change.
//! Nothing is sent over the network.

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};

use core_ipc::{HistoryResolution, Request, Response};

use crate::client::{response_kind, CliError, PipeClient};
use crate::format;

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(pairs) => pairs
                .iter()
                .rev()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Number(value) => value.parse().ok(),
            _ => None,
        }
    }

    fn to_json(&self) -> String {
        match self {
            Json::Null => "null".to_string(),
            Json::Bool(value) => {
                if *value {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            Json::Number(value) => value.clone(),
            Json::String(value) => json_string(value),
            Json::Array(items) => {
                let body = items
                    .iter()
                    .map(Json::to_json)
                    .collect::<Vec<_>>()
                    .join(",");
                format!("[{body}]")
            }
            Json::Object(pairs) => {
                let body = pairs
                    .iter()
                    .map(|(key, value)| format!("{}:{}", json_string(key), value.to_json()))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("{{{body}}}")
            }
        }
    }
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn parse(mut self) -> Result<Json, String> {
        self.skip_ws();
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing data at byte {}", self.pos));
        }
        Ok(value)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(Json::String(self.parse_string()?)),
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(Json::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(format!("unexpected byte 0x{other:02x} at byte {}", self.pos)),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.bump();
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(Json::Object(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key at byte {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(format!("expected ':' at byte {}", self.pos));
            }
            let value = self.parse_value()?;
            pairs.push((key, value));
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
        Ok(Json::Object(pairs))
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.bump();
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
        Ok(Json::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(format!("expected string at byte {}", self.pos));
        }
        let mut out = Vec::new();
        loop {
            let byte = self
                .bump()
                .ok_or_else(|| "unterminated JSON string".to_string())?;
            match byte {
                b'"' => break,
                b'\\' => {
                    let escape = self
                        .bump()
                        .ok_or_else(|| "unterminated JSON escape".to_string())?;
                    match escape {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code)).unwrap_or('\u{FFFD}');
                            let mut buffer = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
                        }
                        other => {
                            return Err(format!(
                                "invalid escape \\{} at byte {}",
                                other as char, self.pos
                            ));
                        }
                    }
                }
                other => out.push(other),
            }
        }
        String::from_utf8(out).map_err(|_| "JSON string is not valid UTF-8".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut value = 0u16;
        for _ in 0..4 {
            let byte = self
                .bump()
                .ok_or_else(|| "short \\u escape".to_string())?;
            let digit = match byte {
                b'0'..=b'9' => u16::from(byte - b'0'),
                b'a'..=b'f' => u16::from(byte - b'a') + 10,
                b'A'..=b'F' => u16::from(byte - b'A') + 10,
                _ => return Err(format!("invalid hex digit at byte {}", self.pos)),
            };
            value = (value << 4) | digit;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while matches!(
            self.peek(),
            Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        ) {
            self.pos += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number".to_string())?;
        if text.is_empty() {
            return Err(format!("invalid number at byte {start}"));
        }
        Ok(Json::Number(text.to_string()))
    }
}

/// Runs the read-only MCP server until stdin closes.
pub fn run() -> Result<(), CliError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut client = PipeClient::new();
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) => {
                eprintln!("garud mcp: cannot read stdin: {err}");
                break;
            }
        }
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        if let Some(response) = handle_line(&mut client, text) {
            if writeln!(writer, "{response}").is_err() || writer.flush().is_err() {
                break;
            }
        }
    }
    Ok(())
}

fn handle_line(client: &mut PipeClient, text: &str) -> Option<String> {
    let request = match Parser::new(text).parse() {
        Ok(value) => value,
        Err(err) => {
            return Some(error_response(
                Json::Null,
                -32700,
                &format!("parse error: {err}"),
            ));
        }
    };
    let id = request.get("id").cloned();
    let has_id = id.is_some();
    let id = id.unwrap_or(Json::Null);
    let method = request.get("method").and_then(Json::as_str).unwrap_or("");
    if method.is_empty() {
        return if has_id {
            Some(error_response(id, -32600, "invalid request: missing method"))
        } else {
            None
        };
    }
    if method.starts_with("notifications/") || !has_id {
        return None;
    }

    let result = match method {
        "initialize" => Ok(initialize_result(&request)),
        "ping" => Ok(Json::Object(Vec::new())),
        "tools/list" => Ok(tools_list_result()),
        "tools/call" => tools_call(client, &request),
        other => Err((-32601, format!("method `{other}` is not available"))),
    };
    match result {
        Ok(result) => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
            id.to_json(),
            result.to_json()
        )),
        Err((code, message)) => Some(error_response(id, code, &message)),
    }
}

fn error_response(id: Json, code: i32, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        id.to_json(),
        json_string(message)
    )
}

fn initialize_result(request: &Json) -> Json {
    let version = request
        .get("params")
        .and_then(|params| params.get("protocolVersion"))
        .and_then(Json::as_str)
        .unwrap_or("2024-11-05");
    Json::Object(vec![
        (
            "protocolVersion".to_string(),
            Json::String(version.to_string()),
        ),
        (
            "capabilities".to_string(),
            Json::Object(vec![(
                "tools".to_string(),
                Json::Object(Vec::new()),
            )]),
        ),
        (
            "serverInfo".to_string(),
            Json::Object(vec![
                ("name".to_string(), Json::String("garud".to_string())),
                (
                    "version".to_string(),
                    Json::String(env!("CARGO_PKG_VERSION").to_string()),
                ),
            ]),
        ),
    ])
}

fn empty_schema() -> Json {
    Json::Object(vec![
        ("type".to_string(), Json::String("object".to_string())),
        (
            "properties".to_string(),
            Json::Object(Vec::new()),
        ),
    ])
}

fn time_range_schema(include_resolution: bool) -> Json {
    let mut properties = vec![
        (
            "from_ms".to_string(),
            Json::Object(vec![
                ("type".to_string(), Json::String("number".to_string())),
                (
                    "description".to_string(),
                    Json::String("Start time in Unix milliseconds".to_string()),
                ),
            ]),
        ),
        (
            "to_ms".to_string(),
            Json::Object(vec![
                ("type".to_string(), Json::String("number".to_string())),
                (
                    "description".to_string(),
                    Json::String("End time in Unix milliseconds".to_string()),
                ),
            ]),
        ),
    ];
    if include_resolution {
        properties.push((
            "resolution".to_string(),
            Json::Object(vec![
                ("type".to_string(), Json::String("string".to_string())),
                (
                    "enum".to_string(),
                    Json::Array(vec![
                        Json::String("second".to_string()),
                        Json::String("10s".to_string()),
                        Json::String("minute".to_string()),
                    ]),
                ),
            ]),
        ));
    }
    Json::Object(vec![
        ("type".to_string(), Json::String("object".to_string())),
        ("properties".to_string(), Json::Object(properties)),
    ])
}

fn tool_definition(name: &str, description: &str, schema: Json) -> Json {
    Json::Object(vec![
        ("name".to_string(), Json::String(name.to_string())),
        (
            "description".to_string(),
            Json::String(description.to_string()),
        ),
        ("inputSchema".to_string(), schema),
    ])
}

fn tools_list_result() -> Json {
    let tools = vec![
        tool_definition(
            "get_snapshot",
            "Current telemetry snapshot for every lane, GPU adapters, and process count.",
            empty_schema(),
        ),
        tool_definition(
            "list_processes",
            "Forensic process table with parent PID, user, integrity, and signature status.",
            empty_schema(),
        ),
        tool_definition(
            "list_process_samples",
            "Current per-process CPU, RAM, disk, and network usage.",
            empty_schema(),
        ),
        tool_definition(
            "list_sockets",
            "Live TCP and UDP sockets with process owner and DNS attribution when known.",
            empty_schema(),
        ),
        tool_definition(
            "list_rules",
            "Current per-app firewall rules.",
            empty_schema(),
        ),
        tool_definition(
            "list_events",
            "Timeline event pins in a time range (defaults to the last 24 hours).",
            time_range_schema(false),
        ),
        tool_definition(
            "get_history",
            "Telemetry history frames in a time range (defaults to the last 5 minutes).",
            time_range_schema(true),
        ),
        tool_definition(
            "list_audit",
            "Recent audit log entries.",
            empty_schema(),
        ),
        tool_definition(
            "get_auto_rules",
            "Current smart auto-rules and the last load error, if any.",
            empty_schema(),
        ),
    ];
    Json::Object(vec![("tools".to_string(), Json::Array(tools))])
}

fn tools_call(client: &mut PipeClient, request: &Json) -> Result<Json, (i32, String)> {
    let params = request.get("params");
    let name = params
        .and_then(|params| params.get("name"))
        .and_then(Json::as_str)
        .ok_or_else(|| (-32602, "tools/call requires params.name".to_string()))?;
    let arguments = params.and_then(|params| params.get("arguments"));
    match call_tool(client, name, arguments) {
        Ok(text) => Ok(tool_content(&text, false)),
        Err(err) => Ok(tool_content(&err.to_string(), true)),
    }
}

fn tool_content(text: &str, is_error: bool) -> Json {
    Json::Object(vec![
        (
            "content".to_string(),
            Json::Array(vec![Json::Object(vec![
                ("type".to_string(), Json::String("text".to_string())),
                ("text".to_string(), Json::String(text.to_string())),
            ])]),
        ),
        ("isError".to_string(), Json::Bool(is_error)),
    ])
}

fn arg_i64(arguments: Option<&Json>, key: &str, default: i64) -> i64 {
    arguments
        .and_then(|args| args.get(key))
        .and_then(Json::as_i64)
        .unwrap_or(default)
}

fn arg_str<'a>(arguments: Option<&'a Json>, key: &str) -> Option<&'a str> {
    arguments
        .and_then(|args| args.get(key))
        .and_then(Json::as_str)
}

fn expect_kind(response: Response, expected: &str) -> Result<Response, CliError> {
    match response {
        Response::Error(_) => Err(CliError::Unexpected(format!(
            "daemon returned an error while expecting {expected}"
        ))),
        other if response_kind(&other) == expected => Ok(other),
        other => Err(CliError::Unexpected(format!(
            "expected {expected}, got {}",
            response_kind(&other)
        ))),
    }
}

fn call_tool(
    client: &mut PipeClient,
    name: &str,
    arguments: Option<&Json>,
) -> Result<String, CliError> {
    match name {
        "get_snapshot" => match expect_kind(client.send(Request::GetSnapshot)?, "Snapshot")? {
            Response::Snapshot(frame) => Ok(format::snapshot_text(&frame)),
            _ => Err(CliError::Unexpected("unexpected response variant".to_string())),
        },
        "list_processes" => {
            match expect_kind(client.send(Request::ListProcesses)?, "Processes")? {
                Response::Processes(records) => Ok(format::processes_text(&records, false)),
                _ => Err(CliError::Unexpected("unexpected response variant".to_string())),
            }
        }
        "list_process_samples" => match expect_kind(
            client.send(Request::ListProcessSamples)?,
            "ProcessSamples",
        )? {
            Response::ProcessSamples(samples) => {
                Ok(format::process_samples_text(&samples, true))
            }
            _ => Err(CliError::Unexpected("unexpected response variant".to_string())),
        },
        "list_sockets" => match expect_kind(client.send(Request::ListSockets)?, "Sockets")? {
            Response::Sockets(sockets) => Ok(format::sockets_text(&sockets)),
            _ => Err(CliError::Unexpected("unexpected response variant".to_string())),
        },
        "list_rules" => match expect_kind(client.send(Request::ListRules)?, "Rules")? {
            Response::Rules(rules) => Ok(format::rules_text(&rules)),
            _ => Err(CliError::Unexpected("unexpected response variant".to_string())),
        },
        "list_events" => {
            let to_ms = arg_i64(arguments, "to_ms", format::now_ms().saturating_add(60_000));
            let from_ms = arg_i64(arguments, "from_ms", to_ms.saturating_sub(86_400_000));
            match expect_kind(
                client.send(Request::ListEvents { from_ms, to_ms })?,
                "Events",
            )? {
                Response::Events(events) => Ok(format::events_text(&events)),
                _ => Err(CliError::Unexpected("unexpected response variant".to_string())),
            }
        }
        "get_history" => {
            let to_ms = arg_i64(arguments, "to_ms", format::now_ms());
            let from_ms = arg_i64(arguments, "from_ms", to_ms.saturating_sub(300_000));
            let resolution = match arg_str(arguments, "resolution").unwrap_or("second") {
                "10s" | "ten_seconds" | "tenseconds" => HistoryResolution::TenSeconds,
                "minute" | "1m" | "min" => HistoryResolution::Minute,
                _ => HistoryResolution::Second,
            };
            match expect_kind(
                client.send(Request::GetHistory {
                    from_ms,
                    to_ms,
                    resolution,
                })?,
                "History",
            )? {
                Response::History(frames) => Ok(format::history_text(&frames)),
                _ => Err(CliError::Unexpected("unexpected response variant".to_string())),
            }
        }
        "list_audit" => match expect_kind(client.send(Request::ListAudit)?, "Audit")? {
            Response::Audit(entries) => Ok(format::audit_text(&entries)),
            _ => Err(CliError::Unexpected("unexpected response variant".to_string())),
        },
        "get_auto_rules" => match expect_kind(client.send(Request::GetAutoRules)?, "AutoRules")? {
            Response::AutoRules { rules, error } => {
                Ok(format::auto_rules_text(&rules, error.as_deref()))
            }
            _ => Err(CliError::Unexpected("unexpected response variant".to_string())),
        },
        other => Err(CliError::Unexpected(format!(
            "tool `{other}` is not available in read-only mode"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_reads_nested_mcp_requests() {
        let value = Parser::new(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_history","arguments":{"from_ms":10,"to_ms":20,"resolution":"10s"}}}"#,
        )
        .parse()
        .expect("parse");
        assert_eq!(value.get("id").and_then(Json::as_i64), Some(7));
        assert_eq!(value.get("method").and_then(Json::as_str), Some("tools/call"));
        let arguments = value
            .get("params")
            .and_then(|params| params.get("arguments"));
        assert_eq!(arg_i64(arguments, "from_ms", 0), 10);
        assert_eq!(arg_i64(arguments, "to_ms", 0), 20);
        assert_eq!(arg_str(arguments, "resolution"), Some("10s"));
    }

    #[test]
    fn strings_round_trip_escapes() {
        let value = Parser::new(r#""line\nquote\"slash\\""#)
            .parse()
            .expect("parse");
        assert_eq!(value.as_str(), Some("line\nquote\"slash\\"));
        assert_eq!(json_string("a\"b\nc"), "\"a\\\"b\\nc\"");
    }

    #[test]
    fn tool_list_is_read_only() {
        let result = tools_list_result().to_json();
        assert!(result.contains("get_snapshot"), "{result}");
        assert!(result.contains("list_processes"), "{result}");
        assert!(result.contains("get_history"), "{result}");
        assert!(result.contains("list_events"), "{result}");
        assert!(!result.contains("kill"), "{result}");
        assert!(!result.contains("suspend"), "{result}");
        assert!(!result.contains("unlock"), "{result}");
    }
}
