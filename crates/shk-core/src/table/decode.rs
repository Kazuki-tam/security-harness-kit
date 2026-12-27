//! Turns file bytes into text without guessing silently: the caller learns
//! which encoding was used, and gets the bytes back when none fits.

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

/// Whether invalid UTF-8 is more likely damaged UTF-8 (a broken or cut-off
/// character, or a few rows in another encoding) than CP932. Japanese UTF-8
/// can be valid CP932 by accident, which would turn the whole file into other
/// characters. The reverse happens too, for a character here and there (`邉`),
/// so Japanese characters have to make up 80% of the non-ASCII bytes.
fn is_damaged_utf8(bytes: &[u8]) -> bool {
    let non_ascii = bytes.iter().filter(|b| !b.is_ascii()).count();
    let japanese: usize = bytes
        .utf8_chunks()
        .flat_map(|chunk| chunk.valid().chars())
        // Punctuation and kana, common kanji, full-width and half-width forms.
        .filter(|c| matches!(c, '\u{3000}'..='\u{30ff}' | '\u{4e00}'..='\u{9fff}' | '\u{ff00}'..='\u{ffef}'))
        .map(char::len_utf8)
        .sum();
    japanese * 5 >= non_ascii * 4
}

/// The number of CP932 bytes `ch` was decoded from.
pub fn cp932_len(ch: char) -> usize {
    match ch {
        '\0'..='\u{80}' | '\u{ff61}'..='\u{ff9f}' => 1,
        _ => 2,
    }
}

/// `source` read as UTF-8, with one replacement character for every byte that
/// is not part of a valid character, so places can be mapped back to bytes.
pub fn utf8_view(source: &[u8]) -> String {
    // Reserved in full: growing would leave copies of the text behind.
    let mut view = String::with_capacity(source.len() * char::REPLACEMENT_CHARACTER.len_utf8());
    for chunk in source.utf8_chunks() {
        for ch in chunk.valid().chars() {
            // A replacement character of the file itself has several bytes.
            let count = if ch == char::REPLACEMENT_CHARACTER {
                ch.len_utf8()
            } else {
                1
            };
            view.extend(std::iter::repeat_n(ch, count));
        }
        view.extend(chunk.invalid().iter().map(|_| char::REPLACEMENT_CHARACTER));
    }
    view
}

/// The number of bytes `ch` stands for in a [`utf8_view`].
pub fn utf8_view_len(ch: char) -> usize {
    match ch {
        char::REPLACEMENT_CHARACTER => 1,
        _ => ch.len_utf8(),
    }
}

/// Decodes `bytes` strictly: a byte order mark decides, then UTF-8, then CP932
/// if `allow_cp932` is set. CP932 is a guess, since other legacy encodings can
/// be valid CP932 by accident (short EUC-JP text, for example), so callers
/// should tell the user when it was used.
///
/// Valid UTF-8 is not copied. The other input bytes are zeroized once dropped.
pub fn decode_text(bytes: Vec<u8>, allow_cp932: bool) -> Result<DecodedText, UndecodableText> {
    if let Some(encoding) = utf16_bom_encoding(&bytes) {
        return transcode(bytes.into(), 2, encoding);
    }
    let bytes = match String::from_utf8(bytes) {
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
        Err(err) => Zeroizing::new(err.into_bytes()),
    };
    if allow_cp932 && !bytes.starts_with(UTF8_BOM) && !is_damaged_utf8(&bytes) {
        return transcode(bytes, 0, TextEncoding::Cp932);
    }
    Err(UndecodableText {
        bytes,
        encoding: TextEncoding::Utf8,
    })
}

fn transcode(
    bytes: Zeroizing<Vec<u8>>,
    bom_len: usize,
    encoding: TextEncoding,
) -> Result<DecodedText, UndecodableText> {
    let decoded = encoding
        .codec()
        .decode_without_bom_handling_and_without_replacement(&bytes[bom_len..])
        .map(|text| text.into_owned());
    match decoded {
        Some(text) => Ok(DecodedText {
            text,
            encoding,
            source: Some(bytes),
        }),
        None => Err(UndecodableText { bytes, encoding }),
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
        // UTF-8 rows followed by a CP932 one.
        let mut bytes = "氏名,住所\n見本,横浜市西区\n".as_bytes().to_vec();
        bytes.extend_from_slice(&SHIFT_JIS.encode("田中,見本\n").0);
        assert_eq!(failed(&bytes, true).encoding, TextEncoding::Utf8);
        // CP932 text with accidental UTF-8 sequences of two bytes (half-width
        // kana) and of three bytes (the surname) stays CP932.
        for text in [
            "ﾃｱﾄｲﾅｳ ﾔﾏﾀﾞ",
            "齊藤,x\n齊藤,y\n",
            "渡邉太郎,1\n",
            "渡邉誠",
            "邉誠",
        ] {
            let (bytes, _, _) = SHIFT_JIS.encode(text);
            assert_eq!(decoded(&bytes, true), (text.into(), TextEncoding::Cp932));
        }
    }

    #[test]
    fn cp932_len_matches_every_decodable_character() {
        for lead in 0x00..=0xffu8 {
            let single = [lead];
            if let (text, false) = SHIFT_JIS.decode_without_bom_handling(&single) {
                assert_eq!(text.chars().map(cp932_len).sum::<usize>(), 1, "{lead:x}");
            }
            for trail in 0x40..=0xffu8 {
                let pair = [lead, trail];
                let (text, malformed) = SHIFT_JIS.decode_without_bom_handling(&pair);
                if !malformed {
                    let len: usize = text.chars().map(cp932_len).sum();
                    assert_eq!(len, 2, "{lead:x} {trail:x}");
                }
            }
        }
    }

    #[test]
    fn utf8_view_maps_back_to_bytes() {
        let source = b"a\x83\x41\xc3\xa9\xe3\x81\n\xef\xbf\xbd";
        let view = utf8_view(source);
        assert_eq!(
            view,
            "a\u{fffd}Aé\u{fffd}\u{fffd}\n\u{fffd}\u{fffd}\u{fffd}"
        );
        assert_eq!(view.chars().map(utf8_view_len).sum::<usize>(), source.len());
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
