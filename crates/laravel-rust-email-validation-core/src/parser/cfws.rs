//! Comment, DoubleQuote and FoldingWhiteSpace from egulias/email-validator 4.0.5 (MIT).

use crate::{Warning, lexer::GENERIC};

use super::{ParseResult, Parser, Reason};

impl Parser<'_> {
    pub(super) fn folding_whitespace(&mut self) -> ParseResult {
        let current = self.lexer.current().text;
        if self.escaped() || !matches!(current, " " | "\t" | "\r" | "\n" | "\r\n") {
            return Ok(());
        }
        let previous = self.lexer.previous();
        let next = self.lexer.peek(1);
        if current == "\r\n" && !matches!(next.text, " " | "\t") {
            return Err(self.error(Reason::CrlfX2));
        }
        if current == "\r" {
            return Err(self.error(Reason::CrNoLf));
        }
        if next.code == GENERIC && previous.text != "@" {
            return Err(self.error(Reason::AtextAfterCfws));
        }
        if current == "\n" {
            return Err(self.error(Reason::ExpectingCtext));
        }
        self.warnings.push(if next.text == "@" || previous.text == "@" {
            Warning::CfwsNearAt
        } else {
            Warning::CfwsWithFws
        });
        Ok(())
    }

    pub(super) fn comment(&mut self, in_domain: bool) -> ParseResult {
        if self.lexer.current().text == ")" {
            return Err(self.error(Reason::UnopenedComment));
        }
        if self.limits.max_comment_depth == 0 {
            return Err(self.error(Reason::CommentNestingTooDeep));
        }
        let opening = self.lexer.current().text;
        let has_closing = self.lexer.has_later(')');
        if has_closing {
            self.warnings.push(Warning::Comment);
        }
        let mut depth = 1_isize;
        let mut quoted_part = None;
        let result = loop {
            let next = self.lexer.peek(1);
            let at_boundary = if in_domain {
                depth == 0 && next.text == "."
            } else {
                next.text == "@"
            };
            if at_boundary || next.text.is_empty() {
                break if has_closing {
                    self.finish_comment(depth, at_boundary, in_domain)
                } else {
                    Err(crate::InvalidEmail::new(Reason::UnclosedComment, opening))
                };
            }

            if self.lexer.current().text == "\\" && matches!(next.text, " " | "\t" | "\u{7f}") {
                quoted_part = Some(Warning::QuotedPart(
                    self.lexer.previous().code,
                    self.lexer.current().code,
                ));
            }
            self.lexer.advance();
            match next.text {
                "(" => {
                    depth += 1;
                    if depth.is_positive() && depth.unsigned_abs() > self.limits.max_comment_depth {
                        break Err(self.error(Reason::CommentNestingTooDeep));
                    }
                }
                ")" => depth -= 1,
                _ => {}
            }
        };
        if has_closing {
            self.warnings.extend(quoted_part);
        }
        if result.is_ok() && !in_domain {
            self.warnings.push(Warning::CfwsNearAt);
        }
        result
    }

    fn finish_comment(&self, depth: isize, at_boundary: bool, in_domain: bool) -> ParseResult {
        if depth < 0 {
            return Err(self.error(Reason::UnopenedComment));
        }
        if depth > 0 {
            return Err(self.error(Reason::UnclosedComment));
        }
        if !at_boundary {
            let details = if in_domain {
                "DOT not found near CLOSEPARENTHESIS"
            } else {
                "ATEX is not expected after closing comments"
            };
            return Err(self.atext(details));
        }
        Ok(())
    }

    pub(super) fn double_quote(&mut self) -> ParseResult {
        let mut warning = self.check_quote()?;
        let mut folding = false;
        self.lexer.advance();

        let result = loop {
            let current = self.lexer.current().text;
            if matches!(current, "\"" | "") {
                let previous = self.lexer.previous().text;
                if previous == "\\" {
                    match self.check_quote() {
                        Ok(new_warning) => warning = new_warning,
                        Err(error) => break Err(error),
                    }
                } else if self.lexer.peek(1).text != "@" {
                    break Err(self.atext("Expecting ATEXT between DQUOTE"));
                }
                break Ok(());
            }
            folding |= matches!(current, "\r" | "\n" | "\t");
            if current == "\\" && self.lexer.peek(1).text == "\"" {
                self.lexer.advance();
            }
            self.lexer.advance();
            if !self.escaped() && matches!(self.lexer.current().text, "\0" | "\r" | "\n" | "\t") {
                break Err(self.atext("Expecting ATEXT between DQUOTE"));
            }
        };

        self.warnings.push(warning);
        if folding {
            self.warnings.push(Warning::CfwsWithFws);
        }
        result
    }

    fn check_quote(&self) -> Result<Warning, crate::InvalidEmail> {
        let previous = self.lexer.previous();
        if previous.code == GENERIC && self.lexer.peek(1).code == GENERIC {
            return Err(self.atext(
                "https://tools.ietf.org/html/rfc5322#section-3.2.4 - quoted string should be a unit",
            ));
        }
        if !self.lexer.has_later('"') {
            return Err(self.error(Reason::UnclosedQuotedString));
        }
        Ok(Warning::QuotedString(
            previous.text.into(),
            self.lexer.current().text.into(),
        ))
    }
}
