use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;

use crate::MAX_FRAME_BYTES;

/// Wire protocol framing and validation errors.
#[derive(Debug, Error)]
pub enum FrameError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("received empty zero-length frame")]
    EmptyFrame,

    #[error("frame length {len} exceeds maximum allowed {max} bytes")]
    FrameTooLarge { len: usize, max: usize },

    #[error("unexpected EOF while reading frame")]
    UnexpectedEof,
}

/// Encode `value` as JSON and write a 4-byte big-endian length-prefixed frame.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), FrameError> {
    let payload = serde_json::to_vec(value)?;
    if payload.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Read a 4-byte big-endian length-prefixed JSON frame and deserialize it into `T`.
///
/// Returns `Ok(None)` if the stream is cleanly closed at a frame boundary (0 header bytes read).
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, FrameError> {
    let mut header = [0u8; 4];
    match read_exact_or_eof(reader, &mut header)? {
        ReadHeader::CleanEof => return Ok(None),
        ReadHeader::Ok => {}
    }

    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            len,
            max: MAX_FRAME_BYTES,
        });
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::UnexpectedEof
        } else {
            FrameError::Io(e)
        }
    })?;

    let msg = serde_json::from_slice(&payload)?;
    Ok(Some(msg))
}

enum ReadHeader {
    CleanEof,
    Ok,
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<ReadHeader, FrameError> {
    let mut read_so_far = 0usize;
    while read_so_far < buf.len() {
        match reader.read(&mut buf[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(ReadHeader::CleanEof);
                } else {
                    return Err(FrameError::UnexpectedEof);
                }
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(ReadHeader::Ok)
}

/// Async Tokio framing helpers (enabled via the `async` feature for the host CLI/MCP server).
#[cfg(feature = "async")]
pub mod async_io {
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::*;

    pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> Result<(), FrameError>
    where
        W: AsyncWrite + Unpin,
        T: Serialize,
    {
        let payload = serde_json::to_vec(value)?;
        if payload.is_empty() {
            return Err(FrameError::EmptyFrame);
        }
        if payload.len() > MAX_FRAME_BYTES {
            return Err(FrameError::FrameTooLarge {
                len: payload.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        let len = payload.len() as u32;
        writer.write_all(&len.to_be_bytes()).await?;
        writer.write_all(&payload).await?;
        writer.flush().await?;
        Ok(())
    }

    pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, FrameError>
    where
        R: AsyncRead + Unpin,
        T: DeserializeOwned,
    {
        let mut header = [0u8; 4];
        let mut read_so_far = 0usize;
        while read_so_far < header.len() {
            let n = reader.read(&mut header[read_so_far..]).await?;
            if n == 0 {
                if read_so_far == 0 {
                    return Ok(None);
                } else {
                    return Err(FrameError::UnexpectedEof);
                }
            }
            read_so_far += n;
        }

        let len = u32::from_be_bytes(header) as usize;
        if len == 0 {
            return Err(FrameError::EmptyFrame);
        }
        if len > MAX_FRAME_BYTES {
            return Err(FrameError::FrameTooLarge {
                len,
                max: MAX_FRAME_BYTES,
            });
        }

        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await.map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                FrameError::UnexpectedEof
            } else {
                FrameError::Io(e)
            }
        })?;

        let msg = serde_json::from_slice(&payload)?;
        Ok(Some(msg))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::messages::{GuestRequest, GuestResponse};

    #[test]
    fn roundtrip_multiple_frames() {
        let mut buf = Vec::new();
        let req1 = GuestRequest::Ping;
        let req2 = GuestRequest::Exec {
            command: "uname -a".to_string(),
            timeout_secs: 30,
        };
        let req3 = GuestRequest::SyncIn {
            payload_bytes: 4096,
            compressed: true,
            clean: true,
        };

        write_frame(&mut buf, &req1).unwrap();
        write_frame(&mut buf, &req2).unwrap();
        write_frame(&mut buf, &req3).unwrap();

        let mut cursor = Cursor::new(buf);
        assert_eq!(read_frame::<_, GuestRequest>(&mut cursor).unwrap(), Some(req1));
        assert_eq!(read_frame::<_, GuestRequest>(&mut cursor).unwrap(), Some(req2));
        assert_eq!(read_frame::<_, GuestRequest>(&mut cursor).unwrap(), Some(req3));
        assert_eq!(read_frame::<_, GuestRequest>(&mut cursor).unwrap(), None);
    }

    #[test]
    fn roundtrip_responses() {
        let mut buf = Vec::new();
        let resp = GuestResponse::ExecOk {
            exit_code: 0,
            stdout: "Linux krunbox\n".to_string(),
            stderr: String::new(),
            duration_ms: 14,
            timed_out: false,
        };
        write_frame(&mut buf, &resp).unwrap();
        let mut cursor = Cursor::new(buf);
        let decoded: Option<GuestResponse> = read_frame(&mut cursor).unwrap();
        assert_eq!(decoded, Some(resp));
    }

    #[test]
    fn rejects_zero_length_frame() {
        let mut cursor = Cursor::new(0u32.to_be_bytes().to_vec());
        let err = read_frame::<_, GuestRequest>(&mut cursor).unwrap_err();
        assert!(matches!(err, FrameError::EmptyFrame));
    }

    #[test]
    fn rejects_oversized_frame() {
        let oversized = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes().to_vec();
        let mut cursor = Cursor::new(oversized);
        let err = read_frame::<_, GuestRequest>(&mut cursor).unwrap_err();
        assert!(matches!(err, FrameError::FrameTooLarge { .. }));
    }

    #[test]
    fn rejects_truncated_header_and_payload() {
        let mut partial_header = Cursor::new(vec![0x00, 0x01]);
        let err = read_frame::<_, GuestRequest>(&mut partial_header).unwrap_err();
        assert!(matches!(err, FrameError::UnexpectedEof));

        let mut truncated_payload = Vec::new();
        truncated_payload.extend_from_slice(&20u32.to_be_bytes());
        truncated_payload.extend_from_slice(b"{\"op\":\"ping\"}");
        let mut cursor = Cursor::new(truncated_payload);
        let err = read_frame::<_, GuestRequest>(&mut cursor).unwrap_err();
        assert!(matches!(err, FrameError::UnexpectedEof));
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn async_roundtrip_frame() {
        let mut buf = Vec::new();
        let req = GuestRequest::Exec {
            command: "echo async".to_string(),
            timeout_secs: 15,
        };
        async_io::write_frame(&mut buf, &req).await.unwrap();
        let mut cursor = Cursor::new(buf);
        let decoded: Option<GuestRequest> = async_io::read_frame(&mut cursor).await.unwrap();
        assert_eq!(decoded, Some(req));
        assert_eq!(
            async_io::read_frame::<_, GuestRequest>(&mut cursor)
                .await
                .unwrap(),
            None
        );
    }
}
