/// A release of Rook as one number, so that a later one is larger: 0.10.1 is
/// 10001.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Release(pub u64);

impl Release {
    /// Read a release as people write it. None unless it is three numbers
    /// below 1000, with dots between them.
    pub const fn parse(text: &str) -> Option<Release> {
        let text = text.as_bytes();
        let (mut number, mut part, mut digits, mut dots) = (0, 0, 0, 0);
        let mut at = 0;
        while at < text.len() {
            match text[at] {
                digit @ b'0'..=b'9' if digits < 3 => {
                    part = part * 10 + (digit - b'0') as u64;
                    digits += 1;
                }
                b'.' if digits > 0 && dots < 2 => {
                    number = (number + part) * 1000;
                    (part, digits) = (0, 0);
                    dots += 1;
                }
                _ => return None,
            }
            at += 1;
        }
        if digits > 0 && dots == 2 {
            Some(Release(number + part))
        } else {
            None
        }
    }
}

impl core::fmt::Display for Release {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let Release(n) = *self;
        write!(f, "{}.{}.{}", n / 1_000_000, n / 1000 % 1000, n % 1000)
    }
}

#[cfg(test)]
mod tests {
    use super::Release;
    use std::string::ToString;

    #[test]
    fn a_release_reads_as_it_is_written() {
        for (text, number) in [
            ("0.0.0", 0),
            ("0.10.1", 10_001),
            ("1.2.3", 1_002_003),
            ("999.999.999", 999_999_999),
        ] {
            assert_eq!(Release::parse(text), Some(Release(number)));
            assert_eq!(Release(number).to_string(), text);
        }
    }

    #[test]
    fn anything_else_is_not_a_release() {
        for text in [
            "", ".", "1", "1.2", "1.2.", ".1.2", "1..2", "1.2.3.", "1.2.3.4", "1000.0.0",
            "0.0.1000", "1.2.x", "v1.2.3", " 1.2.3", "-1.2.3",
        ] {
            assert_eq!(Release::parse(text), None, "{text:?}");
        }
    }
}
