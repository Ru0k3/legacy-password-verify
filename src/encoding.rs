//! Hex, base64 and crypt-base64 codecs. Encoding only, no cryptography.

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// itoa64 alphabet used by phpass and the unix crypt family.
pub(crate) const ITOA64: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn b64_val(c: u8) -> Option<u8> {
    B64.iter().position(|&x| x == c).map(|i| i as u8)
}

/// Decode standard base64, with or without padding. Rejects whitespace and
/// any non-alphabet byte, lengths that cannot be valid base64, incorrect
/// padding, and non-canonical encodings whose unused trailing bits are
/// non-zero (so one checksum has exactly one accepted spelling, up to
/// omitted padding).
pub(crate) fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
    }
    let padding = bytes.len() - end;
    if padding > 2 {
        return None;
    }
    let data = &bytes[..end];
    if data.len() % 4 == 1 {
        return None;
    }
    // Padding, when present, must be exactly the canonical amount.
    if padding > 0 {
        let want = match data.len() % 4 {
            2 => 2,
            3 => 1,
            _ => return None,
        };
        if padding != want || bytes.len() % 4 != 0 {
            return None;
        }
    }
    let mut out = Vec::with_capacity(data.len() * 3 / 4 + 3);
    for chunk in data.chunks(4) {
        let mut vals = [0u8; 4];
        for (i, &c) in chunk.iter().enumerate() {
            vals[i] = b64_val(c)?;
        }
        let n = chunk.len();
        // Unused trailing bits in the final character must be zero,
        // otherwise the same bytes have multiple accepted spellings.
        if n == 2 && vals[1] & 0x0f != 0 {
            return None;
        }
        if n == 3 && vals[2] & 0x03 != 0 {
            return None;
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if n > 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if n > 3 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Some(out)
}

/// Decode passlib "adapted base64": standard alphabet with `+` written as
/// `.` and padding stripped (used by the `$pbkdf2-*$` schemes). Canonical
/// trailing bits are enforced by [`b64_decode`].
pub(crate) fn ab64_decode(s: &str) -> Option<Vec<u8>> {
    if s.contains('+') || s.contains('=') {
        return None;
    }
    let translated: String = s.chars().map(|c| if c == '.' { '+' } else { c }).collect();
    b64_decode(&translated)
}

/// Decode a PHC-string base64 field (standard alphabet, no padding), also
/// accepting passlib's adapted alphabet (`.` for `+`). Used only to
/// validate identified modern hashes in `needs_update`; never to verify.
pub(crate) fn phc_b64_decode(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.contains('=') {
        return None;
    }
    if s.contains('.') {
        ab64_decode(s)
    } else {
        b64_decode(s)
    }
}

pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    bytes
        .chunks_exact(2)
        .map(|pair| Some((val(pair[0])? << 4) | val(pair[1])?))
        .collect()
}

pub(crate) fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Whether every byte is in the crypt-base64 alphabet (`./0-9A-Za-z`).
pub(crate) fn is_crypt_b64(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| itoa64_index(c).is_some())
}

/// Append `count` crypt-base64 chars encoding `value`, least significant
/// 6 bits first (the unix crypt / phpass output convention).
pub(crate) fn crypt_b64_push(out: &mut String, mut value: u32, count: usize) {
    for _ in 0..count {
        out.push(ITOA64[(value & 0x3f) as usize] as char);
        value >>= 6;
    }
}

pub(crate) fn itoa64_index(c: u8) -> Option<u32> {
    ITOA64.iter().position(|&x| x == c).map(|i| i as u32)
}
