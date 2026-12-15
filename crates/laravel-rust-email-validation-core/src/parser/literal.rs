//! DomainLiteral parsing from egulias/email-validator 4.0.5 (MIT).

use crate::{Warning, lexer::IPV6_TAG};

use super::{ParseResult, Parser, Reason};

impl Parser<'_> {
    pub(super) fn domain_literal(&mut self) -> ParseResult {
        if !self.lexer.has_later(']') {
            return Err(self.error(Reason::ExpectingDomainLiteralClose));
        }

        let first = self.lexer.peek(1);
        if first.text == ":" || (first.code == IPV6_TAG && self.lexer.peek(2).text == "::") {
            self.warnings.push(Warning::Ipv6ColonStart);
        }

        let mut address = String::new();
        let mut ipv6_tag = false;
        let mut obsolete = false;
        loop {
            let current = self.lexer.current();
            if current.text == "\0" {
                return Err(self.error(Reason::ExpectingDtext));
            }
            if matches!(current.text, "\n" | "\\" | "\u{7f}") && !obsolete {
                self.warnings.push(Warning::ObsoleteDtext);
                obsolete = true;
            }
            if self.lexer.peek(1).text == "[" {
                return Err(self.error(Reason::ExpectingDtext));
            }
            if matches!(self.lexer.peek(1).text, "\t" | " " | "\r\n") {
                self.warnings.push(Warning::CfwsWithFws);
                // PHP appends the FWS warnings and reindexes the existing warnings.
                // A later obsolete DTEXT token can then add a second warning.
                let _ = self.folding_whitespace();
                obsolete = false;
            }

            if self.lexer.peek(1).text == "\r" {
                return Err(self.error(Reason::CrNoLf));
            }
            if current.text == "\\" {
                return Err(self.error(Reason::UnusualElements(current.text.into())));
            }
            if current.text == "]" {
                break;
            }
            ipv6_tag |= current.code == IPV6_TAG;
            if current.text != "[" {
                address.push_str(current.text);
            }
            self.lexer.advance();
        }

        let ipv4 = ipv4_suffix(&address);
        if ipv4 == Some(0) {
            self.warnings.push(Warning::AddressLiteral);
        } else if ipv6_tag {
            self.warnings.push(Warning::AddressLiteral);
            if let Some(offset) = ipv4 {
                address.truncate(offset);
                address.push_str("0:0");
            }
            self.ipv6_warnings(address.as_bytes().get(5..).unwrap_or_default());
        } else {
            self.warnings.push(Warning::DomainLiteral);
        }
        Ok(())
    }

    fn ipv6_warnings(&mut self, address: &[u8]) {
        if self.lexer.previous().text == ":" {
            self.warnings.push(Warning::Ipv6ColonEnd);
        }
        let mut group_count = 0;
        let mut bad_group = false;
        for group in address.split(|&byte| byte == b':') {
            let group = group.strip_suffix(b"\n").unwrap_or(group);
            group_count += 1;
            bad_group |= group.len() > 4 || !group.iter().all(u8::is_ascii_hexdigit);
        }
        if bad_group {
            self.warnings.push(Warning::Ipv6BadChar);
        }
        let mut colons = address.windows(2).filter(|window| *window == b"::");
        if colons.next().is_some() {
            let max_groups = if address.starts_with(b"::") || address.ends_with(b"::") {
                9
            } else {
                8
            };
            if colons.next().is_some() {
                self.warnings.push(Warning::Ipv6DoubleColon);
            } else if group_count > max_groups {
                self.warnings.push(Warning::Ipv6MaxGroups);
            } else if group_count == max_groups {
                self.warnings.push(Warning::Ipv6Deprecated);
            }
        } else if group_count != 8 {
            self.warnings.push(Warning::Ipv6GroupCount);
        }
    }
}

fn ipv4_suffix(address: &str) -> Option<usize> {
    // At most the last 15 bytes can match. The PHP pattern allows leading zeroes.
    let bytes = address.as_bytes();
    let mut end = bytes.len() - usize::from(bytes.last() == Some(&b'\n'));
    for part in 0..4 {
        let start = end.saturating_sub(3);
        let mut first = end;
        while first > start && bytes[first - 1].is_ascii_digit() {
            first -= 1;
        }
        if first == end || address.get(first..end)?.parse::<u8>().is_err() {
            return None;
        }
        if part == 3 {
            let word_before =
                first > 0 && (bytes[first - 1].is_ascii_alphanumeric() || bytes[first - 1] == b'_');
            return (!word_before).then_some(first);
        }
        end = first.checked_sub(1)?;
        if bytes[end] != b'.' {
            return None;
        }
    }
    None
}
