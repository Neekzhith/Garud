//! Binary framing for the Named Pipe.
//!
//! A frame is a 4-byte little-endian body length, then the body. The body is
//! `bincode` over `serde`. The reader checks the length against
//! [`MAX_FRAME_BYTES`] before it allocates, so a bad header cannot exhaust
//! memory.

use std::io::{Read, Write};

use serde::de::DeserializeOwned;
use serde::Serialize;

/// Largest body Garud accepts, in bytes.
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Width of the length prefix.
pub const LENGTH_PREFIX_BYTES: usize = 4;

/// A framing failure.
#[derive(Debug)]
pub enum FrameError {
    /// The pipe failed. A read that returns `UnexpectedEof` means the peer closed.
    Io(std::io::Error),
    /// The header announced a body larger than [`MAX_FRAME_BYTES`].
    TooLarge { length: usize },
    /// The header announced a body of zero bytes.
    Empty,
    /// The value could not be encoded.
    Encode(bincode::Error),
    /// The bytes could not be decoded.
    Decode(bincode::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Io(err) => write!(f, "pipe error: {err}"),
            FrameError::TooLarge { length } => write!(
                f,
                "frame of {length} bytes is larger than the {MAX_FRAME_BYTES} byte limit"
            ),
            FrameError::Empty => write!(f, "frame body is empty"),
            FrameError::Encode(err) => write!(f, "frame encode failed: {err}"),
            FrameError::Decode(err) => write!(f, "frame decode failed: {err}"),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FrameError::Io(err) => Some(err),
            FrameError::Encode(err) | FrameError::Decode(err) => Some(&**err),
            FrameError::TooLarge { .. } | FrameError::Empty => None,
        }
    }
}

impl From<std::io::Error> for FrameError {
    fn from(err: std::io::Error) -> Self {
        FrameError::Io(err)
    }
}

impl FrameError {
    /// `true` when the peer closed the pipe in a normal way.
    pub fn is_closed(&self) -> bool {
        matches!(
            self,
            FrameError::Io(err) if err.kind() == std::io::ErrorKind::UnexpectedEof
                || err.kind() == std::io::ErrorKind::BrokenPipe
        )
    }
}

/// Encodes one value into a complete frame: prefix and body.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, FrameError> {
    let body = bincode::serialize(value).map_err(FrameError::Encode)?;
    if body.is_empty() {
        return Err(FrameError::Empty);
    }
    if body.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge { length: body.len() });
    }

    let mut frame = Vec::with_capacity(LENGTH_PREFIX_BYTES + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decodes one complete frame, prefix and body.
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, FrameError> {
    if frame.len() < LENGTH_PREFIX_BYTES {
        return Err(FrameError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "frame is shorter than its length prefix",
        )));
    }

    let mut length_bytes = [0u8; LENGTH_PREFIX_BYTES];
    length_bytes.copy_from_slice(&frame[..LENGTH_PREFIX_BYTES]);
    let length = u32::from_le_bytes(length_bytes) as usize;

    if length == 0 {
        return Err(FrameError::Empty);
    }
    if length > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge { length });
    }

    let body = &frame[LENGTH_PREFIX_BYTES..];
    if body.len() != length {
        return Err(FrameError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!(
                "frame announced {length} bytes but carried {}",
                body.len()
            ),
        )));
    }

    bincode::deserialize(body).map_err(FrameError::Decode)
}

/// Writes one framed value. Returns the number of bytes written.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<usize, FrameError> {
    let frame = encode_frame(value)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(frame.len())
}

/// Reads one framed value.
///
/// A closed pipe comes back as [`FrameError::Io`] with `UnexpectedEof`; check
/// it with [`FrameError::is_closed`].
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, FrameError> {
    let mut length_bytes = [0u8; LENGTH_PREFIX_BYTES];
    reader.read_exact(&mut length_bytes)?;

    let length = u32::from_le_bytes(length_bytes) as usize;
    if length == 0 {
        return Err(FrameError::Empty);
    }
    if length > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge { length });
    }

    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;

    bincode::deserialize(&body).map_err(FrameError::Decode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{ClientMessage, Request, Response, ServerMessage};

    #[test]
    fn client_message_round_trips_through_a_pipe() {
        let message = ClientMessage::new(Request::KillProcess { pid: 4242 });
        let mut buffer: Vec<u8> = Vec::new();
        let written = write_frame(&mut buffer, &message).expect("write");
        assert_eq!(written, buffer.len());

        let mut cursor = std::io::Cursor::new(buffer);
        let decoded: ClientMessage = read_frame(&mut cursor).expect("read");
        assert_eq!(decoded, message);
    }

    #[test]
    fn server_message_round_trips_in_memory() {
        let message = ServerMessage::new(Response::Pong {
            protocol_version: crate::protocol::PROTOCOL_VERSION,
        });
        let frame = encode_frame(&message).expect("encode");
        let decoded: ServerMessage = decode_frame(&frame).expect("decode");
        assert_eq!(decoded, message);
    }

    #[test]
    fn oversized_header_is_rejected_before_it_allocates() {
        let mut frame = vec![0u8; LENGTH_PREFIX_BYTES];
        frame.copy_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
        let result: Result<ClientMessage, _> = decode_frame(&frame);
        assert!(matches!(result, Err(FrameError::TooLarge { .. })));
    }

    #[test]
    fn empty_body_is_rejected() {
        let frame = [0u8, 0, 0, 0];
        let result: Result<ClientMessage, _> = decode_frame(&frame);
        assert!(matches!(result, Err(FrameError::Empty)));
    }
}
