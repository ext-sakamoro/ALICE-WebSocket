//! `CloseCode` + validation (per RFC 6455).

use crate::errors::WsError;

// Close codes
// ---------------------------------------------------------------------------

/// Well-known WebSocket close status codes (RFC 6455 Section 7.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseCode {
    Normal,
    GoingAway,
    ProtocolError,
    Unsupported,
    NoStatus,
    Abnormal,
    InvalidPayload,
    PolicyViolation,
    TooLarge,
    MandatoryExtension,
    InternalError,
    TlsHandshake,
    Other(u16),
}

impl CloseCode {
    /// Convert a `u16` into a `CloseCode`.
    #[must_use]
    pub const fn from_u16(code: u16) -> Self {
        match code {
            1000 => Self::Normal,
            1001 => Self::GoingAway,
            1002 => Self::ProtocolError,
            1003 => Self::Unsupported,
            1005 => Self::NoStatus,
            1006 => Self::Abnormal,
            1007 => Self::InvalidPayload,
            1008 => Self::PolicyViolation,
            1009 => Self::TooLarge,
            1010 => Self::MandatoryExtension,
            1011 => Self::InternalError,
            1015 => Self::TlsHandshake,
            other => Self::Other(other),
        }
    }

    /// Convert to `u16`.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Normal => 1000,
            Self::GoingAway => 1001,
            Self::ProtocolError => 1002,
            Self::Unsupported => 1003,
            Self::NoStatus => 1005,
            Self::Abnormal => 1006,
            Self::InvalidPayload => 1007,
            Self::PolicyViolation => 1008,
            Self::TooLarge => 1009,
            Self::MandatoryExtension => 1010,
            Self::InternalError => 1011,
            Self::TlsHandshake => 1015,
            Self::Other(c) => c,
        }
    }

    /// Returns `true` if this close code is valid to send in a close frame.
    ///
    /// The same set [`validate_close_code`] accepts on receive.
    #[must_use]
    pub const fn is_sendable(self) -> bool {
        is_frame_code(self.to_u16())
    }
}

/// The codes that may appear in a close frame, on either side.
///
/// - 1000-1003 and 1007-1014: the codes registered in the IANA "WebSocket Close Code Number"
///   registry for the 1000-2999 range (RFC 6455 Section 7.4.1 defines 1000-1011; 1012 Service
///   Restart, 1013 Try Again Later and 1014 Bad Gateway were registered later).
/// - Not 1004 (reserved), 1005, 1006 and 1015: RFC 6455 Section 7.4.1 says these must not be
///   set as the status code of a close frame.
/// - Not 1016-2999: unassigned in the range RFC 6455 Section 7.4.2 reserves for the protocol.
/// - 3000-4999: the ranges RFC 6455 Section 7.4.2 gives to registered libraries and to
///   private use.
const fn is_frame_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Validate that a close code is legal to appear in a close frame.
///
/// # Errors
///
/// Returns `WsError::InvalidCloseCode` if the code is not valid.
pub const fn validate_close_code(code: u16) -> Result<(), WsError> {
    if is_frame_code(code) {
        Ok(())
    } else {
        Err(WsError::InvalidCloseCode(code))
    }
}
