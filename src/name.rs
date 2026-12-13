//! Domain names as sequences of labels.

use std::fmt;

use crate::Error;

/// A fully qualified domain name, stored as raw labels (without the root label).
#[derive(Clone, Debug, Default)]
pub struct Name {
    labels: Vec<Vec<u8>>,
}

impl Name {
    /// The root name, `.`.
    pub fn root() -> Self {
        Name { labels: Vec::new() }
    }

    /// Builds a name from raw labels. Returns an error if any label is empty or
    /// longer than 63 bytes, or if the whole name is longer than 255 bytes.
    pub fn from_labels(labels: Vec<Vec<u8>>) -> Result<Self, Error> {
        for l in &labels {
            if l.is_empty() {
                return Err(Error::new("empty label in name"));
            }
            if l.len() > 63 {
                return Err(Error::new("label longer than 63 bytes"));
            }
        }
        let n = Name { labels };
        if n.wire_len() > 255 {
            return Err(Error::new("name longer than 255 bytes"));
        }
        Ok(n)
    }

    /// Parses a name in presentation format, such as `www.example.com` or
    /// `www.example.com.`. Supports `\.` and `\DDD` escapes.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        if s.is_empty() || s == "." {
            return Ok(Name::root());
        }
        let bytes = s.as_bytes();
        let mut labels = Vec::new();
        let mut cur = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            if c == b'\\' {
                if i + 3 < bytes.len()
                    && bytes[i + 1].is_ascii_digit()
                    && bytes[i + 2].is_ascii_digit()
                    && bytes[i + 3].is_ascii_digit()
                {
                    let v: u32 = std::str::from_utf8(&bytes[i + 1..i + 4])
                        .unwrap()
                        .parse()
                        .unwrap();
                    if v > 255 {
                        return Err(Error::new("bad \\DDD escape in name"));
                    }
                    cur.push(v as u8);
                    i += 4;
                } else if i + 1 < bytes.len() {
                    cur.push(bytes[i + 1]);
                    i += 2;
                } else {
                    return Err(Error::new("dangling backslash in name"));
                }
            } else if c == b'.' {
                if cur.is_empty() {
                    return Err(Error::new("empty label in name"));
                }
                labels.push(std::mem::take(&mut cur));
                i += 1;
            } else {
                cur.push(c);
                i += 1;
            }
        }
        if !cur.is_empty() {
            labels.push(cur);
        }
        Name::from_labels(labels)
    }

    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    /// Number of labels, not counting the root. `www.example.com.` has 3.
    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    /// Length of the uncompressed wire form, including the final zero byte.
    pub fn wire_len(&self) -> usize {
        self.labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1
    }

    /// The name with its leftmost label removed. The parent of the root is the root.
    pub fn parent(&self) -> Name {
        if self.labels.is_empty() {
            return Name::root();
        }
        Name {
            labels: self.labels[1..].to_vec(),
        }
    }

    /// The rightmost `n` labels of this name, as a name.
    pub fn suffix(&self, n: usize) -> Name {
        let n = n.min(self.labels.len());
        Name {
            labels: self.labels[self.labels.len() - n..].to_vec(),
        }
    }

    /// Prepends a label to this name.
    pub fn prepend(&self, label: &[u8]) -> Name {
        let mut labels = vec![label.to_vec()];
        labels.extend(self.labels.iter().cloned());
        Name { labels }
    }

    /// Every ancestor from the top-level domain down to this name, shortest first,
    /// not including the root. For `www.example.com.` that is `com.`,
    /// `example.com.`, `www.example.com.`.
    pub fn ancestors_top_down(&self) -> Vec<Name> {
        (1..=self.labels.len()).map(|n| self.suffix(n)).collect()
    }

    /// True if `self` is equal to `other` or a subdomain of it (case-insensitive).
    pub fn is_subdomain_of(&self, other: &Name) -> bool {
        if other.labels.len() > self.labels.len() {
            return false;
        }
        self.suffix(other.labels.len()) == *other
    }

    /// Uncompressed wire form, preserving case.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        for l in &self.labels {
            out.push(l.len() as u8);
            out.extend_from_slice(l);
        }
        out.push(0);
        out
    }

    /// Canonical wire form for DNSSEC: uncompressed, ASCII letters lowercased.
    pub fn to_canonical_wire(&self) -> Vec<u8> {
        let mut out = self.to_wire();
        out.make_ascii_lowercase();
        out
    }

    /// The canonical (lowercased) version of this name.
    pub fn to_lowercase(&self) -> Name {
        Name {
            labels: self.labels.iter().map(|l| l.to_ascii_lowercase()).collect(),
        }
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.labels.len() == other.labels.len()
            && self
                .labels
                .iter()
                .zip(&other.labels)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }
}

impl Eq for Name {}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels.is_empty() {
            return f.write_str(".");
        }
        for l in &self.labels {
            for &b in l {
                match b {
                    b'.' | b'\\' | b'"' | b'(' | b')' | b';' | b'@' | b'$' => {
                        write!(f, "\\{}", b as char)?
                    }
                    0x21..=0x7e => write!(f, "{}", b as char)?,
                    _ => write!(f, "\\{:03}", b)?,
                }
            }
            f.write_str(".")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_display() {
        let n = Name::parse("www.Example.com").unwrap();
        assert_eq!(n.label_count(), 3);
        assert_eq!(n.to_string(), "www.Example.com.");
        assert_eq!(n, Name::parse("WWW.example.COM.").unwrap());
        assert_eq!(Name::parse(".").unwrap().to_string(), ".");
        assert_eq!(Name::parse("a\\.b.c").unwrap().label_count(), 2);
        assert_eq!(Name::parse("a\\046b.c").unwrap().to_string(), "a\\.b.c.");
    }

    #[test]
    fn rejects_bad_names() {
        assert!(Name::parse("a..b").is_err());
        assert!(Name::parse(&"a".repeat(64)).is_err());
        let long = vec!["abcdefghij"; 26].join(".");
        assert!(Name::parse(&long).is_err());
    }

    #[test]
    fn ancestors_and_wire() {
        let n = Name::parse("www.example.com.").unwrap();
        let a: Vec<String> = n
            .ancestors_top_down()
            .iter()
            .map(|x| x.to_string())
            .collect();
        assert_eq!(a, vec!["com.", "example.com.", "www.example.com."]);
        assert_eq!(n.to_wire(), b"\x03www\x07example\x03com\x00".to_vec());
        assert!(n.is_subdomain_of(&Name::parse("COM").unwrap()));
        assert!(n.is_subdomain_of(&Name::root()));
        assert!(!Name::parse("com").unwrap().is_subdomain_of(&n));
        assert_eq!(
            Name::parse("WWW.Example.COM").unwrap().to_canonical_wire(),
            n.to_wire()
        );
    }
}
