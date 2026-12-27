//! Turns file bytes into text without guessing silently: the caller learns
//! which encoding was used, and gets the bytes back when none fits.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use encoding_rs::{Encoding, SHIFT_JIS, UTF_16BE, UTF_16LE};
use zeroize::Zeroizing;

const UTF8_BOM: &[u8] = &[0xef, 0xbb, 0xbf];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
    /// Windows-31J, which is what `encoding_rs` decodes as Shift_JIS.
    Cp932,
}

impl TextEncoding {
    pub fn is_utf16(self) -> bool {
        matches!(self, Self::Utf16Le | Self::Utf16Be)
    }

    fn codec(self) -> &'static Encoding {
        match self {
            Self::Utf8 => encoding_rs::UTF_8,
            Self::Utf16Le => UTF_16LE,
            Self::Utf16Be => UTF_16BE,
            Self::Cp932 => SHIFT_JIS,
        }
    }
}

impl fmt::Display for TextEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.codec().name())
    }
}

/// Text without its byte order mark, and the encoding it was read from.
pub struct DecodedText {
    pub text: String,
    pub encoding: TextEncoding,
    /// The input, when `text` was transcoded from it.
    pub source: Option<Zeroizing<Vec<u8>>>,
}

/// Bytes that are not valid in any encoding that was allowed.
pub struct UndecodableText {
    pub bytes: Zeroizing<Vec<u8>>,
    /// The encoding that failed: the one the byte order mark names, otherwise
    /// the last one tried.
    pub encoding: TextEncoding,
}

impl UndecodableText {
    /// Best-effort text with replacement characters. Only a byte order mark is
    /// reason enough to read broken input as anything but UTF-8.
    pub fn to_lossy(&self) -> String {
        let encoding = if self.encoding.is_utf16() {
            self.encoding
        } else {
            TextEncoding::Utf8
        };
        let (text, _) = encoding.codec().decode_with_bom_removal(&self.bytes);
        text.into_owned()
    }
}

/// UTF-16 encoding named by a leading byte order mark, if any.
pub fn utf16_bom_encoding(bytes: &[u8]) -> Option<TextEncoding> {
    // `FF FE 00 00` is the UTF-32LE mark, which starts like the UTF-16LE one.
    if bytes.starts_with(&[0xff, 0xfe, 0x00, 0x00]) {
        None
    } else if bytes.starts_with(&[0xff, 0xfe]) {
        Some(TextEncoding::Utf16Le)
    } else if bytes.starts_with(&[0xfe, 0xff]) {
        Some(TextEncoding::Utf16Be)
    } else {
        None
    }
}

/// Whether `path` has a CSV or TSV extension.
pub fn is_delimited_text_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("csv") || ext.eq_ignore_ascii_case("tsv"))
}

/// Whether invalid UTF-8 is still more likely damaged UTF-8 than CP932.
/// Japanese UTF-8 can be valid CP932 by accident, so one broken byte would
/// otherwise turn the whole file into other characters. Only sequences of
/// three or more bytes count: half-width kana in CP932 often look like
/// two-byte ones.
fn is_damaged_utf8(bytes: &[u8]) -> bool {
    let (mut long_sequences, mut broken) = (0usize, 0usize);
    for chunk in bytes.utf8_chunks() {
        long_sequences += chunk.valid().chars().filter(|c| c.len_utf8() > 2).count();
        broken += usize::from(!chunk.invalid().is_empty());
    }
    long_sequences > 0 && long_sequences >= broken
}

/// CP932 text in which ASCII that a lead byte took as its second half is
/// visible again.
pub struct RevealedText {
    pub text: String,
    /// Line to the columns in `text` (both 1-based, columns in characters) of
    /// the characters made visible. Each has one inserted character before it.
    pub revealed: HashMap<usize, Vec<usize>>,
}

/// One stray lead byte in front of a word merges with its first letter, which
/// would hide a key or a term from the rules. Splits every such character that
/// is directly followed by more of an ASCII word; ordinary Japanese text in
/// front of a word can look the same, so callers must expect both. `source`
/// must be the CP932 input that `decoded` was read from. `None` if there is
/// nothing to split.
pub fn reveal_swallowed_ascii(source: &[u8], decoded: &str) -> Option<RevealedText> {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut text = String::new();
    let mut revealed: HashMap<usize, Vec<usize>> = HashMap::new();
    let (mut at, mut copied) = (0, 0);
    let (mut line, mut column) = (1, 1);
    // Every CP932 character, one byte or two, decodes to one `char`.
    for (offset, ch) in decoded.char_indices() {
        let double = matches!(source.get(at), Some(0x81..=0x9f | 0xe0..=0xfc));
        if double
            && let Some(&[trail, next]) = source.get(at + 1..at + 3)
            && is_word(trail)
            && is_word(next)
        {
            text.push_str(&decoded[copied..offset]);
            text.push(char::REPLACEMENT_CHARACTER);
            text.push(char::from(trail));
            copied = offset + ch.len_utf8();
            column += 1;
            revealed.entry(line).or_default().push(column);
        }
        at += if double { 2 } else { 1 };
        if ch == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    if revealed.is_empty() {
        return None;
    }
    text.push_str(&decoded[copied..]);
    Some(RevealedText { text, revealed })
}

/// Decodes `bytes` strictly: a byte order mark decides, then UTF-8, then CP932
/// if `allow_cp932` is set. CP932 is a guess, since other legacy encodings can
/// be valid CP932 by accident (short EUC-JP text, for example), so callers
/// should tell the user when it was used.
///
/// Valid UTF-8 is not copied. The other input bytes are zeroized once dropped.
pub fn decode_text(mut bytes: Vec<u8>, allow_cp932: bool) -> Result<DecodedText, UndecodableText> {
    let encoding = if let Some(encoding) = utf16_bom_encoding(&bytes) {
        encoding
    } else {
        bytes = match String::from_utf8(bytes) {
            Ok(mut text) => {
                if text.starts_with('\u{feff}') {
                    text.drain(..UTF8_BOM.len());
                }
                return Ok(DecodedText {
                    text,
                    encoding: TextEncoding::Utf8,
                    source: None,
                });
            }
            Err(err) => err.into_bytes(),
        };
        if !allow_cp932 || bytes.starts_with(UTF8_BOM) || is_damaged_utf8(&bytes) {
            return Err(UndecodableText {
                bytes: bytes.into(),
                encoding: TextEncoding::Utf8,
            });
        }
        TextEncoding::Cp932
    };

    let body = if encoding.is_utf16() {
        &bytes[2..]
    } else {
        &bytes[..]
    };
    let decoded = encoding
        .codec()
        .decode_without_bom_handling_and_without_replacement(body)
        .map(|text| text.into_owned());
    match decoded {
        Some(text) => Ok(DecodedText {
            text,
            encoding,
            source: Some(bytes.into()),
        }),
        None => Err(UndecodableText {
            bytes: bytes.into(),
            encoding,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(bytes: &[u8], allow_cp932: bool) -> (String, TextEncoding) {
        match decode_text(bytes.to_vec(), allow_cp932) {
            Ok(d) => (d.text, d.encoding),
            Err(e) => panic!("undecodable as {}", e.encoding),
        }
    }

    fn failed(bytes: &[u8], allow_cp932: bool) -> UndecodableText {
        match decode_text(bytes.to_vec(), allow_cp932) {
            Ok(d) => panic!("decoded as {}", d.encoding),
            Err(e) => e,
        }
    }

    #[test]
    fn byte_order_marks_decide_and_are_removed() {
        assert_eq!(
            decoded(b"\xef\xbb\xbfa,b", true),
            ("a,b".into(), TextEncoding::Utf8)
        );
        assert_eq!(
            decoded(b"\xff\xfea\0,\0", true),
            ("a,".into(), TextEncoding::Utf16Le)
        );
        assert_eq!(
            decoded(b"\xfe\xff\0a\0,", true),
            ("a,".into(), TextEncoding::Utf16Be)
        );
        // Not retried as CP932 once a mark named the encoding.
        assert_eq!(
            failed(b"\xef\xbb\xbf\x8e\x81", true).encoding,
            TextEncoding::Utf8
        );
        let odd = failed(b"\xff\xfea\0,", true);
        assert_eq!(odd.encoding, TextEncoding::Utf16Le);
        assert_eq!(odd.to_lossy(), "a\u{fffd}");
    }

    #[test]
    fn utf8_wins_over_cp932() {
        assert_eq!(
            decoded("氏名,電話".as_bytes(), true),
            ("氏名,電話".into(), TextEncoding::Utf8)
        );
        assert_eq!(decoded(b"", true), (String::new(), TextEncoding::Utf8));
    }

    #[test]
    fn cp932_is_used_only_when_allowed() {
        // Includes vendor characters that plain Shift_JIS lacks (①, 髙) and
        // trail bytes that equal ASCII `\` and `|` (表, ポ).
        let text = "氏名,①髙橋,表ポ,ｶﾅ\r\n";
        let (bytes, _, unmappable) = SHIFT_JIS.encode(text);
        assert!(!unmappable);
        assert_eq!(decoded(&bytes, true), (text.into(), TextEncoding::Cp932));

        let err = failed(&bytes, false);
        assert_eq!(err.encoding, TextEncoding::Utf8);
        assert_eq!(err.bytes.as_slice(), bytes.as_ref());
        assert_eq!(err.to_lossy(), String::from_utf8_lossy(&bytes));
    }

    #[test]
    fn bytes_invalid_in_cp932_are_returned() {
        // A cut-off character, and Latin-1 `é` followed by a separator.
        for bytes in [&b"a,\x8e"[..], b"caf\xe9,x"] {
            let err = failed(bytes, true);
            assert_eq!(err.encoding, TextEncoding::Cp932);
            assert_eq!(err.bytes.as_slice(), bytes);
            assert_eq!(err.to_lossy(), String::from_utf8_lossy(bytes));
        }
    }

    #[test]
    fn damaged_utf8_is_not_read_as_cp932() {
        let mut bytes = "北海道札幌市北区\ncaf".as_bytes().to_vec();
        bytes.push(0xb0);
        assert!(
            SHIFT_JIS
                .decode_without_bom_handling_and_without_replacement(&bytes)
                .is_some()
        );
        assert_eq!(failed(&bytes, true).encoding, TextEncoding::Utf8);
        // Half-width kana look like short UTF-8 sequences, and stay CP932.
        let (kana, _, _) = SHIFT_JIS.encode("ﾃｱﾄｲﾅｳ ﾔﾏﾀﾞ");
        assert_eq!(decoded(&kana, true).1, TextEncoding::Cp932);
    }

    #[test]
    fn swallowed_letters_are_revealed_with_positions() {
        let source = b"x\n\x95\x5c,\x81key1,\x81key2\n";
        let (text, _) = decoded(source, true);
        let revealed = reveal_swallowed_ascii(source, &text).unwrap();
        assert_eq!(revealed.text, "x\n表,\u{fffd}key1,\u{fffd}key2\n");
        assert_eq!(revealed.revealed, HashMap::from([(2, vec![4, 10])]));

        let (plain, _, _) = SHIFT_JIS.encode("接続,url,本番環境\n");
        let (text, _) = decoded(&plain, true);
        assert!(reveal_swallowed_ascii(&plain, &text).is_none());
    }

    #[test]
    fn short_euc_jp_is_misread_as_cp932() {
        // Known limit, and the reason callers must report the guess.
        let (bytes, _, _) = encoding_rs::EUC_JP.encode("氏名");
        let (text, encoding) = decoded(&bytes, true);
        assert_eq!(encoding, TextEncoding::Cp932);
        assert_ne!(text, "氏名");
    }

    #[test]
    fn delimited_paths_are_csv_and_tsv() {
        for path in ["a.csv", "d/A.CSV", "a.tsv"] {
            assert!(is_delimited_text_path(Path::new(path)), "{path}");
        }
        for path in ["a.txt", "csv", "a.csv.txt", "a.csv/b"] {
            assert!(!is_delimited_text_path(Path::new(path)), "{path}");
        }
    }
}
