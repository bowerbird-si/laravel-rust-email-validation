//! RFC and Message-ID parsers based on egulias/email-validator 4.0.5 (MIT).

mod cfws;
mod literal;

use std::borrow::Cow;

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

use crate::{
    InvalidEmail, InvalidReason as Reason, ValidationOutcome, Warning,
    lexer::{GENERIC, Lexer},
};

type ParseResult = Result<(), InvalidEmail>;

/// Resource limits for PHP-style `EmailParser` and `MessageIDParser` parsing.
///
/// ```
/// use laravel_rust_email_validation_core::ParserLimits;
/// assert_eq!(ParserLimits::default().max_input_bytes, 4096);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ParserLimits {
    /// Maximum UTF-8 input size in bytes.
    pub max_input_bytes: usize,
    /// Maximum nesting of parenthesized comments.
    pub max_comment_depth: usize,
}

impl Default for ParserLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 4096,
            max_comment_depth: 64,
        }
    }
}

impl ParserLimits {
    /// Override the input byte budget.
    pub fn with_max_input_bytes(mut self, bytes: usize) -> Self {
        self.max_input_bytes = bytes;
        self
    }

    /// Override the comment nesting budget.
    pub fn with_max_comment_depth(mut self, depth: usize) -> Self {
        self.max_comment_depth = depth;
        self
    }
}

/// PHP `EmailParser` with bounded input and comment nesting.
///
/// ```
/// use laravel_rust_email_validation_core::EmailParser;
/// let parsed = EmailParser::default().parse("user@example.com");
/// assert_eq!(parsed.domain_part(), "example.com");
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct EmailParser(ParserLimits);

impl EmailParser {
    /// Construct a PHP-style `EmailParser` with explicit resource limits.
    pub fn new(limits: ParserLimits) -> Self {
        Self(limits)
    }

    /// Parse the original input like PHP `EmailParser::parse`.
    pub fn parse<'a>(&self, input: &'a str) -> ParseOutcome<'a> {
        parse(input, self.0, Syntax::Email)
    }
}

/// PHP `MessageIDParser` for the text inside a Message-ID's angle brackets.
///
/// ```
/// use laravel_rust_email_validation_core::MessageIdParser;
/// assert!(MessageIdParser::default().parse("message@example.com").outcome().is_valid());
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct MessageIdParser(ParserLimits);

impl MessageIdParser {
    /// Construct a PHP-style `MessageIDParser` with explicit resource limits.
    pub fn new(limits: ParserLimits) -> Self {
        Self(limits)
    }

    /// Parse the original input like PHP `MessageIDParser::parse`.
    pub fn parse<'a>(&self, input: &'a str) -> ParseOutcome<'a> {
        parse(input, self.0, Syntax::MessageId)
    }
}

/// PHP parser result plus the left and right parts captured during parsing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseOutcome<'a> {
    outcome: ValidationOutcome,
    left: &'a str,
    right: Cow<'a, str>,
}

impl<'a> ParseOutcome<'a> {
    /// Borrow the PHP parser's validation decision and diagnostics.
    pub fn outcome(&self) -> &ValidationOutcome {
        &self.outcome
    }

    /// Extract the PHP parser's decision and diagnostics.
    pub fn into_outcome(self) -> ValidationOutcome {
        self.outcome
    }

    /// Original local part, as in PHP `EmailParser::getLocalPart`.
    pub fn local_part(&self) -> &'a str {
        self.left
    }

    /// Original domain part, as in PHP `EmailParser::getDomainPart`.
    pub fn domain_part(&self) -> &str {
        &self.right
    }

    /// Original ID left part, as in PHP `MessageIDParser::getLeftPart`.
    pub fn left_part(&self) -> &'a str {
        self.left
    }

    /// Original ID right part, as in PHP `MessageIDParser::getRightPart`.
    pub fn right_part(&self) -> &str {
        &self.right
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Syntax {
    Email,
    MessageId,
}

struct Parser<'a> {
    lexer: Lexer<'a>,
    limits: ParserLimits,
    syntax: Syntax,
    warnings: Vec<Warning>,
}

fn parse(input: &str, limits: ParserLimits, syntax: Syntax) -> ParseOutcome<'_> {
    let empty_failure = |reason, token| ParseOutcome {
        outcome: ValidationOutcome::invalid(InvalidEmail::new(reason, token)),
        left: "",
        right: Cow::Borrowed(""),
    };
    if input.len() > limits.max_input_bytes {
        return empty_failure(Reason::InputTooLong, "");
    }

    let lexer = Lexer::new(input);
    if lexer.has_invalid_tokens {
        return empty_failure(Reason::ExpectingAtext("Invalid tokens found".into()), "");
    }
    if lexer.current().text == "@" {
        return empty_failure(Reason::NoLocalPart, "@");
    }

    let mut parser = Parser {
        lexer,
        limits,
        syntax,
        warnings: Vec::new(),
    };
    let mut left = "";
    let mut right = Cow::Borrowed("");
    let error = parser
        .local_part()
        .and_then(|()| {
            left = input[..parser.lexer.current().offset].trim_end_matches('@');
            if left.len() > 64 {
                parser.warnings.push(Warning::LocalTooLong);
            }

            // PHP returns the warnings from the domain parser before those from the local parser.
            let local_warnings = std::mem::take(&mut parser.warnings);
            parser.lexer.advance();
            let start = parser.lexer.current().offset;
            let result = parser.domain_part(input).and_then(|partial| {
                right = Cow::Borrowed(&input[start..]);
                if let Err(error) = parser.check_domain_end() {
                    if let Some(partial) = partial {
                        right = Cow::Owned(partial);
                    }
                    return Err(error);
                }
                if right.len() > 253 {
                    return Err(parser.error(Reason::DomainTooLong));
                }
                Ok(())
            });
            parser.warnings.extend(local_warnings);
            result
        })
        .err();
    if left.len() + right.len() + 1 > 254 {
        parser.warnings.push(Warning::EmailTooLong);
    }

    ParseOutcome {
        outcome: ValidationOutcome::new(error.is_none(), parser.warnings, error),
        left,
        right,
    }
}

impl Parser<'_> {
    fn local_part(&mut self) -> ParseResult {
        while !matches!(self.lexer.current().text, "@" | "") {
            if self.lexer.current().text == "." && self.lexer.previous().text.is_empty() {
                return Err(self.error(Reason::DotAtStart));
            }
            if self.lexer.current().text == "\"" {
                self.double_quote()?;
            }
            if matches!(self.lexer.current().text, "(" | ")") {
                if self.syntax == Syntax::MessageId {
                    return Err(self.error(Reason::CommentsInIdRight));
                }
                self.comment(false)?;
            }

            self.check_consecutive_dots()?;
            let next = self.lexer.peek(1);
            let current = self.lexer.current().text;
            if current == "." && next.text == "@" {
                return Err(self.error(Reason::DotAtEnd));
            }
            if current == "\\" && next.code == GENERIC {
                return Err(self.atext("Found ATOM after escaping"));
            }
            if matches!(current, "," | "]" | "[" | ">" | "<" | ":" | ";") {
                return Err(self.atext("Invalid token found"));
            }
            self.folding_whitespace()?;
            self.lexer.advance();
        }
        Ok(())
    }

    fn domain_part(&mut self, input: &str) -> Result<Option<String>, InvalidEmail> {
        match self.lexer.current().text {
            "." => return Err(self.error(Reason::DotAtStart)),
            "-" => return Err(self.error(Reason::DomainHyphened("After AT".into()))),
            "" => return Err(self.error(Reason::NoDomainPart)),
            " " if self.lexer.peek(1).code != GENERIC => return Err(self.error(Reason::NoDomainPart)),
            "@" => return Err(self.error(Reason::ConsecutiveAt)),
            "(" => self.warnings.push(Warning::DeprecatedComment),
            _ => {}
        }

        let start = self.lexer.current().offset;
        let mut partial = None;
        let mut tld_missing = true;
        let mut label = String::new();
        while !self.lexer.current().text.is_empty() {
            if matches!(self.lexer.current().text, "\\" | "/") {
                return Err(self.error(Reason::CharNotAllowed));
            }
            let mut in_comment = false;
            if matches!(self.lexer.current().text, "(" | ")") {
                // An end-of-domain failure exposes PHP's temporary token accumulation,
                // which skips tokens consumed inside comments.
                partial.get_or_insert_with(|| input[start..self.lexer.current().offset].to_owned());
                self.comment(true)?;
                in_comment = true;
            }

            self.check_consecutive_dots()?;
            if self.lexer.current().text == "[" {
                let result = self.domain_literal();
                self.add_tld_warning(tld_missing);
                result?;
                self.lexer.advance();
                if !self.lexer.current().text.is_empty() {
                    return Err(self.atext("Unexpected data after domain literal"));
                }
                return Ok(None);
            }

            let current = self.lexer.current();
            let next = self.lexer.peek(1);
            if current.text == "." {
                self.check_label_length(&label)?;
                label.clear();
                tld_missing &= next.code != GENERIC;
            }
            // PHP includes the separator in its measurement of the following label.
            label.push_str(current.text);
            if let Some(partial) = &mut partial {
                partial.push_str(current.text);
            }

            self.folding_whitespace()?;
            if current.text == "-" && next.text == "." {
                return Err(self.error(Reason::DomainHyphened("Hypen found near DOT".into())));
            }
            let token_allowed = match self.syntax {
                Syntax::Email => {
                    current.code == GENERIC
                        || matches!(current.text, "-" | ".")
                        || (in_comment && matches!(current.text, "(" | ")"))
                }
                Syntax::MessageId => !matches!(current.text, "\"" | "'" | "`" | ";" | ">" | "<"),
            };
            if !token_allowed {
                return Err(self.atext(format!("Invalid token in domain: {}", current.text)));
            }
            self.lexer.advance();
        }

        self.check_label_length(&label)?;
        self.add_tld_warning(tld_missing);
        Ok(partial)
    }

    fn check_label_length(&self, label: &str) -> ParseResult {
        let too_long = if label.is_ascii() {
            label.len() > 63
        } else {
            Uts46::new()
                .to_ascii(
                    label.as_bytes(),
                    AsciiDenyList::EMPTY,
                    Hyphens::Allow,
                    DnsLength::Ignore,
                )
                .is_ok_and(|ascii| ascii.split('.').any(|part| part.len() > 63))
        };
        if too_long {
            return Err(self.error(Reason::LabelTooLong));
        }
        Ok(())
    }

    fn add_tld_warning(&mut self, missing: bool) {
        if missing {
            self.warnings.push(Warning::Tld);
        }
    }

    fn check_domain_end(&self) -> ParseResult {
        match self.lexer.previous().text {
            "." => Err(self.error(Reason::DotAtEnd)),
            "-" => Err(InvalidEmail::new(
                Reason::DomainHyphened("Hypen found at the end of the domain".into()),
                "-",
            )),
            _ => Ok(()),
        }
    }

    fn check_consecutive_dots(&self) -> ParseResult {
        if self.lexer.current().text == "." && self.lexer.peek(1).text == "." {
            return Err(self.error(Reason::ConsecutiveDot));
        }
        Ok(())
    }

    fn error(&self, reason: Reason) -> InvalidEmail {
        InvalidEmail::new(reason, self.lexer.current().text)
    }

    fn atext(&self, details: impl Into<String>) -> InvalidEmail {
        self.error(Reason::ExpectingAtext(details.into()))
    }

    fn escaped(&self) -> bool {
        self.lexer.previous().text == "\\" && self.lexer.current().code != GENERIC
    }
}
