//! Tokenization follows the catchable patterns of egulias/email-validator 4.0.5 (MIT).

use unicode_general_category::{GeneralCategory, get_general_category};

pub(crate) const GENERIC: i16 = 300;
pub(crate) const IPV6_TAG: i16 = 301;
const INVALID: i16 = 302;

#[derive(Clone, Copy)]
pub(crate) struct Token<'a> {
    pub(crate) text: &'a str,
    pub(crate) code: i16,
    pub(crate) offset: usize,
}

pub(crate) struct Lexer<'a> {
    tokens: Vec<Token<'a>>,
    index: usize,
    end: Token<'a>,
    pub(crate) has_invalid_tokens: bool,
    last_quote: usize,
    last_paren: usize,
    last_bracket: usize,
}

impl<'a> Lexer<'a> {
    pub(crate) fn new(input: &'a str) -> Self {
        let end = Token {
            text: "",
            code: -1,
            offset: input.len(),
        };
        let mut lexer = Self {
            tokens: Vec::new(),
            index: 0,
            end,
            has_invalid_tokens: false,
            last_quote: 0,
            last_paren: 0,
            last_bracket: 0,
        };
        let mut chars = input.char_indices().peekable();
        while let Some((offset, first)) = chars.next() {
            if is_lexer_letter(first) {
                while chars.next_if(|&(_, ch)| is_lexer_letter(ch)).is_some() {}
                chars.next_if(|&(_, ch)| matches!(ch, '4' | '6'));
            } else if first.is_ascii_digit() {
                while chars.next_if(|&(_, ch)| ch.is_ascii_digit()).is_some() {}
            } else if matches!(first, '\r' | ':') {
                let continuation = if first == '\r' { '\n' } else { ':' };
                chars.next_if(|&(_, ch)| ch == continuation);
            }
            let limit = chars.peek().map_or(input.len(), |&(index, _)| index);
            let text = &input[offset..limit];
            let code = classify(text, first);
            lexer.tokens.push(Token { text, code, offset });
            lexer.has_invalid_tokens |= code == INVALID;
            // Keep one-based positions so zero can also represent an absent delimiter.
            match text {
                "\"" => lexer.last_quote = lexer.tokens.len(),
                ")" => lexer.last_paren = lexer.tokens.len(),
                "]" => lexer.last_bracket = lexer.tokens.len(),
                _ => {}
            }
        }
        lexer
    }

    pub(crate) fn current(&self) -> Token<'a> {
        self.token_at(self.index)
    }

    pub(crate) fn previous(&self) -> Token<'a> {
        self.index
            .checked_sub(1)
            .map_or(self.end, |index| self.token_at(index))
    }

    pub(crate) fn peek(&self, distance: usize) -> Token<'a> {
        self.token_at(self.index + distance)
    }

    pub(crate) fn advance(&mut self) -> bool {
        self.index = (self.index + 1).min(self.tokens.len());
        !self.peek(1).text.is_empty()
    }

    pub(crate) fn has_later(&self, delimiter: char) -> bool {
        let last = match delimiter {
            '"' => self.last_quote,
            ')' => self.last_paren,
            ']' => self.last_bracket,
            _ => 0,
        };
        last > self.index + 1
    }

    fn token_at(&self, index: usize) -> Token<'a> {
        self.tokens.get(index).copied().unwrap_or(self.end)
    }
}

fn is_lexer_letter(ch: char) -> bool {
    ch.is_ascii_alphabetic() || matches!(ch, 'K' | 'ſ')
}

fn classify(text: &str, first: char) -> i16 {
    match text {
        "\r\n" => 1310,
        "::" => 5858,
        "IPv6" => IPV6_TAG,
        "¿" => 168,
        "¡" => 173,
        _ if text.len() == 1
            && (first.is_ascii_punctuation() || matches!(first, ' ' | '\t' | '\r' | '\n' | '\0')) =>
        {
            first as i16
        }
        _ if is_lexer_letter(first) || first.is_ascii_digit() => GENERIC,
        _ => match get_general_category(first) {
            GeneralCategory::MathSymbol
            | GeneralCategory::CurrencySymbol
            | GeneralCategory::ModifierSymbol
            | GeneralCategory::OtherSymbol
            | GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::Surrogate
            | GeneralCategory::PrivateUse
            | GeneralCategory::Unassigned => INVALID,
            _ => GENERIC,
        },
    }
}
