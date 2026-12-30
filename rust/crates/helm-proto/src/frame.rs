//! 4 字节大端长度前缀 + UTF-8 JSON 消息帧编解码器。

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;

use crate::MAX_FRAME_SIZE;

/// 帧编解码与 I/O 错误类型。
#[derive(Debug, Error)]
pub enum FrameError {
    /// 负载为空或超过 `MAX_FRAME_SIZE`。
    #[error("非法帧长度：{len} 字节（允许范围 1..={max}）")]
    InvalidLength { len: usize, max: usize },

    /// 读取帧头或帧体时遇到不完整的流截断。
    #[error("读取消息帧时遇到意外 EOF")]
    UnexpectedEof,

    /// JSON 序列化或反序列化失败。
    #[error("JSON 编解码失败：{0}")]
    Json(#[from] serde_json::Error),

    /// 底层流读写失败。
    #[error("流 I/O 错误：{0}")]
    Io(#[from] io::Error),
}

/// 将任意可序列化消息编码为「4 字节大端长度 + UTF-8 JSON 负载」。
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let payload = serde_json::to_vec(msg)?;
    let len = payload.len();
    if len == 0 || len > MAX_FRAME_SIZE {
        return Err(FrameError::InvalidLength {
            len,
            max: MAX_FRAME_SIZE,
        });
    }
    let len_u32 = u32::try_from(len).map_err(|_| FrameError::InvalidLength {
        len,
        max: MAX_FRAME_SIZE,
    })?;

    let mut buf = Vec::with_capacity(4 + len);
    buf.extend_from_slice(&len_u32.to_be_bytes());
    buf.extend_from_slice(&payload);
    Ok(buf)
}

/// 从完整帧切片（含 4 字节长度头）解码消息对象。
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, FrameError> {
    if frame.len() < 4 {
        return Err(FrameError::UnexpectedEof);
    }
    let declared_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if declared_len == 0 || declared_len > MAX_FRAME_SIZE {
        return Err(FrameError::InvalidLength {
            len: declared_len,
            max: MAX_FRAME_SIZE,
        });
    }
    let body = &frame[4..];
    if body.len() != declared_len {
        return Err(FrameError::UnexpectedEof);
    }
    Ok(serde_json::from_slice(body)?)
}

/// 将消息以完整帧形式写入同步流并刷新。
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), FrameError> {
    let bytes = encode_frame(msg)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// 从同步流读取一帧消息。
///
/// 若在帧边界遇到干净 EOF（0 字节可读），返回 `Ok(None)`；
/// 若在帧头或帧体中间发生截断，返回 `Err(FrameError::UnexpectedEof)`。
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, FrameError> {
    let mut header = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut header[read_so_far..]) {
            Ok(0) if read_so_far == 0 => return Ok(None),
            Ok(0) => return Err(FrameError::UnexpectedEof),
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FrameError::Io(e)),
        }
    }

    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME_SIZE {
        return Err(FrameError::InvalidLength {
            len,
            max: MAX_FRAME_SIZE,
        });
    }

    // 分段渐进读取，杜绝恶意客户端仅发 4 字节 4 MiB 帧头即触发大块堆内存分配（OOM DoS）
    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    match reader.take(len as u64).read_to_end(&mut payload) {
        Ok(n) if n == len => Ok(Some(serde_json::from_slice(&payload)?)),
        Ok(_) => Err(FrameError::UnexpectedEof),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(FrameError::UnexpectedEof),
        Err(e) => Err(FrameError::Io(e)),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use serde_json::json;

    use super::*;
    use crate::messages::{Request, Response};

    #[test]
    fn roundtrip_multiple_frames_over_stream() {
        let req = Request::new(1, "hello", Some(json!({ "client_ver": "2.0.0" })));
        let resp = Response::ok(1, json!({ "proto_ver": 1 }));

        let mut wire = Vec::new();
        write_frame(&mut wire, &req).expect("写入请求帧应成功");
        write_frame(&mut wire, &resp).expect("写入响应帧应成功");

        let mut cursor = Cursor::new(wire);
        let decoded_req: Request = read_frame(&mut cursor)
            .expect("读取请求帧不应出错")
            .expect("应读到请求帧");
        let decoded_resp: Response = read_frame(&mut cursor)
            .expect("读取响应帧不应出错")
            .expect("应读到响应帧");
        let eof: Option<Request> = read_frame(&mut cursor).expect("干净 EOF 应返回 Ok(None)");

        assert_eq!(decoded_req, req);
        assert_eq!(decoded_resp, resp);
        assert!(eof.is_none());
    }

    #[test]
    fn rejects_zero_or_oversized_frame_length() {
        let zero_hdr = 0u32.to_be_bytes();
        let mut cur = Cursor::new(zero_hdr.as_slice());
        assert!(matches!(
            read_frame::<_, Request>(&mut cur),
            Err(FrameError::InvalidLength { len: 0, .. })
        ));

        let huge_len = (MAX_FRAME_SIZE as u32) + 1;
        let huge_hdr = huge_len.to_be_bytes();
        let mut cur2 = Cursor::new(huge_hdr.as_slice());
        assert!(matches!(
            read_frame::<_, Request>(&mut cur2),
            Err(FrameError::InvalidLength { .. })
        ));
    }

    #[test]
    fn detects_truncated_header_and_body() {
        let mut partial_hdr = Cursor::new(&[0u8, 0u8][..]);
        assert!(matches!(
            read_frame::<_, Request>(&mut partial_hdr),
            Err(FrameError::UnexpectedEof)
        ));

        let mut truncated_body = Vec::new();
        truncated_body.extend_from_slice(&20u32.to_be_bytes());
        truncated_body.extend_from_slice(b"{\"v\":1}");
        let mut cur = Cursor::new(truncated_body);
        assert!(matches!(
            read_frame::<_, Request>(&mut cur),
            Err(FrameError::UnexpectedEof)
        ));
    }

    #[test]
    fn encode_and_decode_slice_roundtrip() {
        let req = Request::new(7, "status.get", None);
        let bytes = encode_frame(&req).expect("编码应成功");
        let decoded: Request = decode_frame(&bytes).expect("解码应成功");
        assert_eq!(decoded, req);
    }
}
