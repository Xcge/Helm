//! 纯 Rust 轻量 `mihomo` 控制面 HTTP/1.1 客户端（私有 UDS 或回环 `127.0.0.1` + Secret）。
//!
//! 彻底替代 6.6 MB 外部 `curl` 二进制；类型系统强制禁止连接非回环网络地址，杜绝控制面泄露。

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use helm_proto::{MihomoProxyHttpParams, MihomoProxyHttpResult, MAX_FRAME_SIZE};
use serde_json::{json, Value};
use thiserror::Error;

/// 受限的 `mihomo` 控制面连接端点（仅允许私有 UDS 或本地回环）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MihomoEndpoint {
    UnixSocket(PathBuf),
    Loopback { port: u16, secret: Option<String> },
}

/// 控制面 HTTP 响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

/// 控制面客户端错误。
#[derive(Debug, Error)]
pub enum ApiError {
    #[error("非法的 HTTP 请求方法或路径：`{0}`")]
    InvalidRequest(String),

    #[error("连接 mihomo 控制面失败：{0}")]
    Io(#[from] std::io::Error),

    #[error("解析 HTTP 响应失败：{0}")]
    InvalidResponse(String),

    #[error("mihomo API 返回非成功状态码 {status}：{body}")]
    HttpStatus { status: u16, body: String },
}

/// 面向 `mihomo` 的零依赖轻量 HTTP/1.1 客户端。
#[derive(Debug, Clone)]
pub struct MihomoApiClient {
    endpoint: MihomoEndpoint,
    timeout: Duration,
}

impl MihomoApiClient {
    pub fn new(endpoint: MihomoEndpoint) -> Self {
        Self {
            endpoint,
            timeout: Duration::from_secs(5),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// 通用 HTTP/1.1 请求（直接支撑 `helm-proto` 的 `mihomo.proxy_http` 聚合转发）。
    pub fn request(
        &self,
        method: &str,
        path: &str,
        extra_headers: &BTreeMap<String, String>,
        body: Option<&str>,
    ) -> Result<HttpResponse, ApiError> {
        let method_upper = method.trim().to_ascii_uppercase();
        if !matches!(
            method_upper.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"
        ) {
            return Err(ApiError::InvalidRequest(format!(
                "方法 `{method}` 不受支持"
            )));
        }
        if !path.starts_with('/') || path.contains('\r') || path.contains('\n') {
            return Err(ApiError::InvalidRequest(format!(
                "路径必须以 `/` 开头且不含 CRLF：`{path}`"
            )));
        }

        let body_bytes = body.map(str::as_bytes).unwrap_or(&[]);
        let mut req_buf = String::with_capacity(256);
        req_buf.push_str(&format!("{method_upper} {path} HTTP/1.1\r\n"));
        req_buf.push_str("Host: localhost\r\n");
        req_buf.push_str("Connection: close\r\n");

        let mut injected_auth = false;
        if let MihomoEndpoint::Loopback {
            secret: Some(sec), ..
        } = &self.endpoint
        {
            if !sec.is_empty() {
                req_buf.push_str(&format!("Authorization: Bearer {sec}\r\n"));
                injected_auth = true;
            }
        }

        let mut has_content_type = false;
        for (k, v) in extra_headers {
            if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
                return Err(ApiError::InvalidRequest(format!("非法请求头：`{k}`")));
            }
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("connection")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding")
                || (injected_auth && k.eq_ignore_ascii_case("authorization"))
            {
                continue;
            }
            if k.eq_ignore_ascii_case("content-type") {
                has_content_type = true;
            }
            req_buf.push_str(&format!("{k}: {v}\r\n"));
        }

        if !body_bytes.is_empty() {
            if !has_content_type {
                req_buf.push_str("Content-Type: application/json\r\n");
            }
            req_buf.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        req_buf.push_str("\r\n");

        let is_head = method_upper == "HEAD";
        match &self.endpoint {
            MihomoEndpoint::UnixSocket(sock_path) => {
                let mut stream = UnixStream::connect(sock_path)?;
                stream.set_read_timeout(Some(self.timeout))?;
                stream.set_write_timeout(Some(self.timeout))?;
                stream.write_all(req_buf.as_bytes())?;
                if !body_bytes.is_empty() {
                    stream.write_all(body_bytes)?;
                }
                stream.flush()?;
                read_http_response(stream, is_head)
            }
            MihomoEndpoint::Loopback { port, .. } => {
                let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port);
                let mut stream = TcpStream::connect_timeout(&addr.into(), self.timeout)?;
                stream.set_read_timeout(Some(self.timeout))?;
                stream.set_write_timeout(Some(self.timeout))?;
                stream.write_all(req_buf.as_bytes())?;
                if !body_bytes.is_empty() {
                    stream.write_all(body_bytes)?;
                }
                stream.flush()?;
                read_http_response(stream, is_head)
            }
        }
    }

    /// 转发 `helm-proto` 的 `mihomo.proxy_http` 请求。
    pub fn proxy_http(
        &self,
        params: &MihomoProxyHttpParams,
    ) -> Result<MihomoProxyHttpResult, ApiError> {
        let resp = self.request(
            &params.method,
            &params.path,
            &params.headers,
            params.body.as_deref(),
        )?;
        Ok(MihomoProxyHttpResult {
            status: resp.status,
            headers: resp.headers,
            body: resp.body,
        })
    }

    /// 查询 `GET /version`（兼作控制面探活）。
    pub fn get_version(&self) -> Result<Value, ApiError> {
        let resp = self.request("GET", "/version", &BTreeMap::new(), None)?;
        if !(200..300).contains(&resp.status) {
            return Err(ApiError::HttpStatus {
                status: resp.status,
                body: resp.body,
            });
        }
        serde_json::from_str(&resp.body)
            .map_err(|e| ApiError::InvalidResponse(format!("解析 /version JSON 失败：{e}")))
    }

    /// 查询策略组与节点列表（`GET /proxies`，用于双核切换健康校验）。
    pub fn get_proxies(&self) -> Result<Value, ApiError> {
        let resp = self.request("GET", "/proxies", &BTreeMap::new(), None)?;
        if !(200..300).contains(&resp.status) {
            return Err(ApiError::HttpStatus {
                status: resp.status,
                body: resp.body,
            });
        }
        serde_json::from_str(&resp.body)
            .map_err(|e| ApiError::InvalidResponse(format!("解析 /proxies JSON 失败：{e}")))
    }

    /// 执行核心内置 DNS 探测（`GET /dns/query?name=...&type=...`，用于双核切换健康校验）。
    pub fn dns_query(&self, name: &str, record_type: &str) -> Result<Value, ApiError> {
        let name_trimmed = name.trim();
        let type_trimmed = record_type.trim();
        if name_trimmed.is_empty()
            || type_trimmed.is_empty()
            || name_trimmed
                .chars()
                .any(|c| c.is_whitespace() || c == '\r' || c == '\n')
            || type_trimmed
                .chars()
                .any(|c| c.is_whitespace() || c == '\r' || c == '\n')
        {
            return Err(ApiError::InvalidRequest(format!(
                "非法 DNS 查询参数：name=`{name}` type=`{record_type}`"
            )));
        }
        let path = format!(
            "/dns/query?name={}&type={}",
            url_encode_path_segment(name_trimmed),
            url_encode_path_segment(type_trimmed)
        );
        let resp = self.request("GET", &path, &BTreeMap::new(), None)?;
        if !(200..300).contains(&resp.status) {
            return Err(ApiError::HttpStatus {
                status: resp.status,
                body: resp.body,
            });
        }
        serde_json::from_str(&resp.body)
            .map_err(|e| ApiError::InvalidResponse(format!("解析 /dns/query JSON 失败：{e}")))
    }

    /// 清理所有活跃连接（`DELETE /connections`，替代旧 `net.inotify` 的 `curl` 子进程）。
    pub fn close_all_connections(&self) -> Result<(), ApiError> {
        let resp = self.request("DELETE", "/connections", &BTreeMap::new(), None)?;
        if !(200..300).contains(&resp.status) {
            return Err(ApiError::HttpStatus {
                status: resp.status,
                body: resp.body,
            });
        }
        Ok(())
    }

    /// 拉取当前活跃连接列表（`GET /connections`）。
    pub fn get_connections(&self) -> Result<Value, ApiError> {
        let resp = self.request("GET", "/connections", &BTreeMap::new(), None)?;
        if !(200..300).contains(&resp.status) {
            return Err(ApiError::HttpStatus {
                status: resp.status,
                body: resp.body,
            });
        }
        serde_json::from_str(&resp.body)
            .map_err(|e| ApiError::InvalidResponse(format!("解析 /connections JSON 失败：{e}")))
    }

    /// 精准断开单条活跃连接（`DELETE /connections/{id}`）。
    pub fn close_connection(&self, conn_id: &str) -> Result<(), ApiError> {
        let trimmed = conn_id.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\r')
            || trimmed.contains('\n')
        {
            return Err(ApiError::InvalidRequest(format!(
                "非法连接 ID：`{conn_id}`"
            )));
        }
        let path = format!("/connections/{}", url_encode_path_segment(trimmed));
        let resp = self.request("DELETE", &path, &BTreeMap::new(), None)?;
        if !(200..300).contains(&resp.status) {
            return Err(ApiError::HttpStatus {
                status: resp.status,
                body: resp.body,
            });
        }
        Ok(())
    }

    /// 局部热重载单个规则集提供者（`PUT /providers/rules/{name}`）。
    pub fn reload_rule_provider(&self, provider_name: &str) -> Result<(), ApiError> {
        let trimmed = provider_name.trim();
        if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
            return Err(ApiError::InvalidRequest(format!(
                "非法规则集名称：`{provider_name}`"
            )));
        }
        let path = format!("/providers/rules/{}", url_encode_path_segment(trimmed));
        let resp = self.request("PUT", &path, &BTreeMap::new(), None)?;
        if !(200..300).contains(&resp.status) {
            return Err(ApiError::HttpStatus {
                status: resp.status,
                body: resp.body,
            });
        }
        Ok(())
    }

    /// 热重载 `config.yaml`（`PUT /configs?force=true`）。
    /// `PUT /configs?force=true`：向核心提交热重载。
    /// 热重载时核心可能同步拉取数百 KB 远程订阅，此处放宽读超时至 30s 防止弱网误判回滚。
    pub fn reload_config(&self, config_path: &str, force: bool) -> Result<(), ApiError> {
        let path = if force {
            "/configs?force=true"
        } else {
            "/configs"
        };
        let payload = json!({ "path": config_path }).to_string();
        let client = self
            .clone()
            .with_timeout(self.timeout.max(Duration::from_secs(30)));
        let resp = client.request("PUT", path, &BTreeMap::new(), Some(&payload))?;
        if !(200..300).contains(&resp.status) {
            return Err(ApiError::HttpStatus {
                status: resp.status,
                body: resp.body,
            });
        }
        Ok(())
    }

    /// 建立指向 `mihomo` 控制面的轻量 RFC 6455 WebSocket 长连接（用于 `/traffic`、`/memory`、`/connections` 等）。
    pub fn connect_ws(&self, path: &str) -> Result<MihomoWsStream, ApiError> {
        if !path.starts_with('/') || path.contains('\r') || path.contains('\n') {
            return Err(ApiError::InvalidRequest(format!(
                "WebSocket 路径必须以 `/` 开头且不含 CRLF：`{path}`"
            )));
        }

        let mut req_buf = String::with_capacity(256);
        req_buf.push_str(&format!("GET {path} HTTP/1.1\r\n"));
        req_buf.push_str("Host: localhost\r\n");
        req_buf.push_str("Upgrade: websocket\r\n");
        req_buf.push_str("Connection: Upgrade\r\n");
        req_buf.push_str("Sec-WebSocket-Key: aGVsbWQtd3MtY2xpZW50IQ==\r\n");
        req_buf.push_str("Sec-WebSocket-Version: 13\r\n");
        if let MihomoEndpoint::Loopback {
            secret: Some(sec), ..
        } = &self.endpoint
        {
            if !sec.is_empty() {
                req_buf.push_str(&format!("Authorization: Bearer {sec}\r\n"));
            }
        }
        req_buf.push_str("\r\n");

        let mut transport = match &self.endpoint {
            MihomoEndpoint::UnixSocket(sock_path) => {
                let mut stream = UnixStream::connect(sock_path)?;
                stream.set_read_timeout(Some(self.timeout))?;
                stream.set_write_timeout(Some(self.timeout))?;
                stream.write_all(req_buf.as_bytes())?;
                stream.flush()?;
                WsTransport::Unix(BufReader::new(stream))
            }
            MihomoEndpoint::Loopback { port, .. } => {
                let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port);
                let mut stream = TcpStream::connect_timeout(&addr.into(), self.timeout)?;
                stream.set_read_timeout(Some(self.timeout))?;
                stream.set_write_timeout(Some(self.timeout))?;
                stream.write_all(req_buf.as_bytes())?;
                stream.flush()?;
                WsTransport::Tcp(BufReader::new(stream))
            }
        };

        let mut status_line = String::new();
        if transport.read_line(&mut status_line)? == 0 {
            return Err(ApiError::InvalidResponse(
                "WebSocket 握手期间对端提前关闭连接".to_string(),
            ));
        }
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                ApiError::InvalidResponse(format!("非法 WebSocket 状态行：{status_line}"))
            })?;

        loop {
            let mut line = String::new();
            let n = transport.read_line(&mut line)?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }

        if status != 101 {
            return Err(ApiError::HttpStatus {
                status,
                body: status_line.trim().to_string(),
            });
        }

        // 握手完成后默认设置 1 秒读超时，便于调用方定期轮询退出标志避免线程泄漏
        let _ = transport.set_read_timeout(Some(Duration::from_secs(1)));
        Ok(MihomoWsStream { transport })
    }
}

/// WebSocket 单次读取结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsFrame {
    /// 完整的文本消息（已自动合并延续分片）。
    Text(String),
    /// 读超时（连接保持存活，调用方可检查停止标志后继续读取）。
    Timeout,
    /// 对端正常关闭或底层连接 EOF。
    Closed,
}

enum WsTransport {
    Unix(BufReader<UnixStream>),
    Tcp(BufReader<TcpStream>),
}

impl WsTransport {
    fn read_line(&mut self, buf: &mut String) -> std::io::Result<usize> {
        match self {
            Self::Unix(r) => r.read_line(buf),
            Self::Tcp(r) => r.read_line(buf),
        }
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        match self {
            Self::Unix(r) => r.read_exact(buf),
            Self::Tcp(r) => r.read_exact(buf),
        }
    }

    fn write_all_and_flush(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Unix(r) => {
                let mut s = r.get_ref();
                s.write_all(bytes)?;
                s.flush()
            }
            Self::Tcp(r) => {
                let mut s = r.get_ref();
                s.write_all(bytes)?;
                s.flush()
            }
        }
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Unix(r) => r.get_ref().set_read_timeout(dur),
            Self::Tcp(r) => r.get_ref().set_read_timeout(dur),
        }
    }
}

/// 零依赖 RFC 6455 客户端流（专为 `mihomo` UDS/回环 JSON 实时流设计）。
pub struct MihomoWsStream {
    transport: WsTransport,
}

impl MihomoWsStream {
    /// 调整读超时（用于控制停止信号的响应延迟）。
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> Result<(), ApiError> {
        self.transport.set_read_timeout(dur)?;
        Ok(())
    }

    /// 读取下一条文本消息，自动处理分片延续、Ping→Pong 回应与 Close 帧。
    pub fn read_text_frame(&mut self) -> Result<WsFrame, ApiError> {
        let mut msg_buf: Vec<u8> = Vec::new();
        let mut assembling = false;
        let mut frag_timeouts = 0u8;

        loop {
            let mut hdr = [0u8; 2];
            if let Err(err) = self.transport.read_exact(&mut hdr) {
                if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                    if !assembling {
                        return Ok(WsFrame::Timeout);
                    }
                    // 分片消息组装中途遇到短读超时，允许短暂继续等待而非立即断开 WS 流
                    frag_timeouts = frag_timeouts.saturating_add(1);
                    if frag_timeouts <= 10 {
                        continue;
                    }
                }
                if err.kind() == ErrorKind::UnexpectedEof {
                    return Ok(WsFrame::Closed);
                }
                return Err(ApiError::Io(err));
            }
            frag_timeouts = 0;

            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let len_code = hdr[1] & 0x7F;

            let payload_len: usize = match len_code {
                0..=125 => len_code as usize,
                126 => {
                    let mut ext = [0u8; 2];
                    self.transport.read_exact(&mut ext)?;
                    u16::from_be_bytes(ext) as usize
                }
                127 => {
                    let mut ext = [0u8; 8];
                    self.transport.read_exact(&mut ext)?;
                    let raw_len = u64::from_be_bytes(ext);
                    if raw_len > MAX_FRAME_SIZE as u64 {
                        return Err(ApiError::InvalidResponse(format!(
                            "WebSocket 帧体积超限：{raw_len} > {MAX_FRAME_SIZE}"
                        )));
                    }
                    raw_len as usize
                }
                _ => unreachable!(),
            };

            if payload_len > MAX_FRAME_SIZE
                || msg_buf.len().saturating_add(payload_len) > MAX_FRAME_SIZE
            {
                return Err(ApiError::InvalidResponse(format!(
                    "WebSocket 消息体积超过上限 {MAX_FRAME_SIZE} 字节"
                )));
            }

            let mask_key = if masked {
                let mut key = [0u8; 4];
                self.transport.read_exact(&mut key)?;
                Some(key)
            } else {
                None
            };

            let mut payload = vec![0u8; payload_len];
            if payload_len > 0 {
                self.transport.read_exact(&mut payload)?;
                if let Some(key) = mask_key {
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= key[i % 4];
                    }
                }
            }

            match opcode {
                // Close 帧
                0x8 => return Ok(WsFrame::Closed),
                // Ping 帧：按 RFC 6455 规范回发带掩码的 Pong 帧
                0x9 => {
                    if payload.len() <= 125 {
                        let _ = self.send_masked_pong(&payload);
                    }
                }
                // Pong 帧：忽略
                0xA => {}
                // Text / Binary 首帧
                0x1 | 0x2 => {
                    msg_buf.clear();
                    msg_buf.extend_from_slice(&payload);
                    if fin {
                        return Ok(WsFrame::Text(
                            String::from_utf8_lossy(&msg_buf).into_owned(),
                        ));
                    }
                    assembling = true;
                }
                // Continuation 延续帧
                0x0 => {
                    if !assembling {
                        return Err(ApiError::InvalidResponse(
                            "收到未预期的 WebSocket 延续帧".to_string(),
                        ));
                    }
                    msg_buf.extend_from_slice(&payload);
                    if fin {
                        return Ok(WsFrame::Text(
                            String::from_utf8_lossy(&msg_buf).into_owned(),
                        ));
                    }
                }
                other => {
                    return Err(ApiError::InvalidResponse(format!(
                        "不支持的 WebSocket opcode：0x{other:x}"
                    )));
                }
            }
        }
    }

    fn send_masked_pong(&mut self, payload: &[u8]) -> std::io::Result<()> {
        let mask_key = [0x48u8, 0x65, 0x6C, 0x6D];
        let mut frame = Vec::with_capacity(6 + payload.len());
        frame.push(0x8A); // FIN=1, opcode=Pong
        frame.push(0x80 | (payload.len() as u8));
        frame.extend_from_slice(&mask_key);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask_key[i % 4]);
        }
        self.transport.write_all_and_flush(&frame)
    }
}

fn url_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 3);
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// HTTP 响应体积与头部安全上限（预留外层 RPC 4 MiB 帧封装余量）。
const MAX_HTTP_HEADER_LINES: usize = 128;
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 3 * 1024 * 1024;

fn read_http_response<R: Read>(stream: R, is_head: bool) -> Result<HttpResponse, ApiError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line)?;
    if n == 0 {
        return Err(ApiError::InvalidResponse(
            "对端在响应状态行前关闭连接".to_string(),
        ));
    }
    if n > MAX_HTTP_HEADER_BYTES {
        return Err(ApiError::InvalidResponse("HTTP 状态行体积超限".to_string()));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ApiError::InvalidResponse(format!("非法 HTTP 状态行：{status_line}")))?;

    let mut headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut header_bytes = n;
    let mut header_lines = 0usize;

    loop {
        let mut line = String::new();
        let read_n = reader.read_line(&mut line)?;
        if read_n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        header_lines += 1;
        header_bytes = header_bytes.saturating_add(read_n);
        if header_lines > MAX_HTTP_HEADER_LINES || header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(ApiError::InvalidResponse(
                "HTTP 响应头行数或体积超过安全上限".to_string(),
            ));
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.insert(key, val);
        }
    }

    let body_bytes = if is_head || matches!(status, 100..=199 | 204 | 304) {
        Vec::new()
    } else if is_chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_BODY_BYTES {
            return Err(ApiError::InvalidResponse(format!(
                "HTTP 响应体超过上限：{len} > {MAX_HTTP_BODY_BYTES}"
            )));
        }
        let mut buf = Vec::with_capacity(len.min(64 * 1024));
        reader.take(len as u64).read_to_end(&mut buf)?;
        if buf.len() != len {
            return Err(ApiError::InvalidResponse(format!(
                "HTTP 响应体截断：期望 {len} 字节，实际 {} 字节",
                buf.len()
            )));
        }
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_HTTP_BODY_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_HTTP_BODY_BYTES {
            return Err(ApiError::InvalidResponse(format!(
                "HTTP 响应体超过上限 {MAX_HTTP_BODY_BYTES} 字节"
            )));
        }
        buf
    };

    Ok(HttpResponse {
        status,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    })
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, ApiError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line)? == 0 {
            break;
        }
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|e| ApiError::InvalidResponse(format!("非法 chunk 长度 `{hex_part}`：{e}")))?;
        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_BODY_BYTES {
            return Err(ApiError::InvalidResponse(format!(
                "HTTP chunked 响应体超过上限 {MAX_HTTP_BODY_BYTES} 字节"
            )));
        }
        let mut chunk = Vec::with_capacity(chunk_size.min(64 * 1024));
        reader.take(chunk_size as u64).read_to_end(&mut chunk)?;
        if chunk.len() != chunk_size {
            return Err(ApiError::InvalidResponse(
                "HTTP chunked 响应块读取提前结束".to_string(),
            ));
        }
        out.extend_from_slice(&chunk);

        // 消费块尾 CRLF
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::thread;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn uds_client_handles_version_chunked_delete_and_reload() {
        let dir = tempdir().expect("创建临时目录应成功");
        let sock_path = dir.path().join("core.sock");
        let listener = UnixListener::bind(&sock_path).expect("绑定 UDS 应成功");

        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept 应成功");
                let mut raw = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = stream.read(&mut chunk).expect("read 应成功");
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_text = String::from_utf8_lossy(&raw[..hdr_end]);
                        let content_len = header_text
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                if k.eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if raw.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&raw);

                if req_str.starts_with("GET /version ") {
                    let body = r#"{"meta":true,"version":"v1.19.34"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else if req_str.starts_with("DELETE /connections ") {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                } else if req_str.starts_with("PUT /configs?force=true ") {
                    assert!(req_str.contains("/data/adb/helm/clash/config.yaml"));
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                }
            }
        });

        let client = MihomoApiClient::new(MihomoEndpoint::UnixSocket(sock_path));
        let ver = client.get_version().expect("GET /version 应成功");
        assert_eq!(ver["version"], "v1.19.34");

        client
            .close_all_connections()
            .expect("DELETE /connections 应成功");
        client
            .reload_config("/data/adb/helm/clash/config.yaml", true)
            .expect("PUT /configs 应成功");

        server.join().expect("模拟服务端线程应正常退出");
    }

    #[test]
    fn rejects_crlf_injection_in_path_or_headers() {
        let client = MihomoApiClient::new(MihomoEndpoint::Loopback {
            port: 9090,
            secret: None,
        });
        assert!(matches!(
            client.request("GET", "/version\r\nX-Inject: 1", &BTreeMap::new(), None),
            Err(ApiError::InvalidRequest(_))
        ));
    }

    #[test]
    fn uds_ws_client_handles_handshake_fragmented_text_ping_pong_and_close() {
        let dir = tempdir().expect("创建临时目录应成功");
        let sock_path = dir.path().join("mihomo_ws.sock");
        let listener = UnixListener::bind(&sock_path).expect("绑定 UDS 应成功");

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept 应成功");
            let mut req = [0u8; 1024];
            let n = stream.read(&mut req).expect("read 应成功");
            let req_str = String::from_utf8_lossy(&req[..n]);
            assert!(req_str.starts_with("GET /traffic HTTP/1.1\r\n"));
            assert!(req_str.contains("Upgrade: websocket"));

            // 1. 101 握手响应 + 紧跟黏包第一条完整 Text 帧
            let mut resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
            let msg1 = br#"{"up":1024,"down":2048}"#;
            resp.push(0x81);
            resp.push(msg1.len() as u8);
            resp.extend_from_slice(msg1);
            stream.write_all(&resp).unwrap();

            // 2. 发送 Ping，校验客户端回发带掩码的 Pong
            stream.write_all(&[0x89, 0x02, b'h', b'i']).unwrap();
            let mut pong = [0u8; 8];
            stream.read_exact(&mut pong).unwrap();
            assert_eq!(pong[0], 0x8A);
            assert_eq!(pong[1], 0x82);
            let unmasked = [pong[6] ^ pong[2], pong[7] ^ pong[3]];
            assert_eq!(&unmasked, b"hi");

            // 3. 发送分片 Text 帧 + Close 帧
            let part1 = br#"{"up":"#;
            let part2 = br#"999}"#;
            let mut frag = Vec::new();
            frag.push(0x01); // FIN=0, Text
            frag.push(part1.len() as u8);
            frag.extend_from_slice(part1);
            frag.push(0x80); // FIN=1, Continuation
            frag.push(part2.len() as u8);
            frag.extend_from_slice(part2);
            frag.extend_from_slice(&[0x88, 0x00]); // Close
            stream.write_all(&frag).unwrap();
        });

        let client = MihomoApiClient::new(MihomoEndpoint::UnixSocket(sock_path));
        let mut ws = client.connect_ws("/traffic").expect("WS 握手应成功");
        assert_eq!(
            ws.read_text_frame().unwrap(),
            WsFrame::Text(r#"{"up":1024,"down":2048}"#.to_string())
        );
        assert_eq!(
            ws.read_text_frame().unwrap(),
            WsFrame::Text(r#"{"up":999}"#.to_string())
        );
        assert_eq!(ws.read_text_frame().unwrap(), WsFrame::Closed);

        server.join().unwrap();
    }

    #[test]
    fn uds_client_encodes_rule_provider_and_closes_single_connection() {
        let dir = tempdir().expect("创建临时目录应成功");
        let sock_path = dir.path().join("mihomo_rules.sock");
        let listener = UnixListener::bind(&sock_path).expect("绑定 UDS 应成功");

        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept 应成功");
                let mut req = [0u8; 1024];
                let n = stream.read(&mut req).expect("read 应成功");
                let req_str = String::from_utf8_lossy(&req[..n]);
                if req_str.starts_with("PUT /providers/rules/%E5%8A%A8%E6%80%81%E7%9B%B4%E8%BF%9E ")
                {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                } else if req_str.starts_with("GET /connections ") {
                    let body = r#"{"connections":[{"id":"conn-1","metadata":{"host":"edith.xiaohongshu.com"}}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else if req_str.starts_with("DELETE /connections/conn-1 ") {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                } else {
                    panic!("收到未预期请求：{req_str}");
                }
            }
        });

        let client = MihomoApiClient::new(MihomoEndpoint::UnixSocket(sock_path));
        client
            .reload_rule_provider("动态直连")
            .expect("UTF-8 provider 名称热重载应成功");
        let conns = client.get_connections().expect("GET /connections 应成功");
        assert_eq!(conns["connections"][0]["id"], "conn-1");
        client
            .close_connection("conn-1")
            .expect("DELETE /connections/conn-1 应成功");

        server.join().unwrap();
    }
}
