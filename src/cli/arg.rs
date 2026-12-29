// SPDX-License-Identifier: AGPL-3.0-only

//! CLI argument definition.

use std::string::String;
use std::vec::Vec;

/// Option or positional argument specification for [`App`](super::App).
#[derive(Debug, Clone)]
pub struct Arg {
    pub name: String,
    pub short: Option<char>,
    pub long: Option<String>,
    pub takes_value: bool,
    /// Substitute value when `--flag[=VALUE]` is passed without `=VALUE`.
    pub optional_value: Option<String>,
    /// Only consume a separate next token for `optional_value` when numeric.
    pub optional_numeric: bool,
    pub required: bool,
    /// Default value used when the flag is omitted.
    pub default: Option<String>,
    pub help: Option<String>,
    pub possible_values: Vec<String>,
    pub multiple: bool,
    pub hidden: bool,
    pub group: Option<String>,
    pub short_help: bool,
    pub positional: bool,
}

impl Arg {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            short: None,
            long: None,
            takes_value: false,
            optional_value: None,
            optional_numeric: false,
            required: false,
            default: None,
            help: None,
            possible_values: Vec::new(),
            multiple: false,
            hidden: false,
            group: None,
            short_help: false,
            positional: false,
        }
    }

    pub fn short(mut self, c: char) -> Self {
        self.short = Some(c);
        self
    }

    pub fn long(mut self, s: impl Into<String>) -> Self {
        self.long = Some(s.into());
        self
    }

    /// Configures `--flag[=VALUE]` to resolve to `default_value` when bare,
    /// while staying unset if omitted from argv.
    pub fn optional_value(mut self, default_value: impl Into<String>) -> Self {
        self.takes_value = true;
        self.optional_value = Some(default_value.into());
        self
    }

    pub fn optional_numeric(mut self) -> Self {
        self.optional_numeric = true;
        self
    }

    pub fn takes_value(mut self, takes: bool) -> Self {
        self.takes_value = takes;
        self
    }

    #[allow(dead_code)]
    pub fn required(mut self, req: bool) -> Self {
        self.required = req;
        self
    }

    #[allow(dead_code)]
    pub fn hidden(mut self, hide: bool) -> Self {
        self.hidden = hide;
        self
    }

    pub fn default(mut self, val: impl Into<String>) -> Self {
        self.default = Some(val.into());
        self
    }

    pub fn help(mut self, h: impl Into<String>) -> Self {
        self.help = Some(h.into());
        self
    }

    pub fn possible_values(mut self, vals: Vec<String>) -> Self {
        self.possible_values = vals;
        self
    }

    pub fn multiple(mut self, mult: bool) -> Self {
        self.multiple = mult;
        self.takes_value = true;
        self
    }

    pub fn positional(mut self, pos: bool) -> Self {
        self.positional = pos;
        self
    }

    pub fn group(mut self, g: impl Into<String>) -> Self {
        self.group = Some(g.into());
        self
    }

    pub fn short_help(mut self, yes: bool) -> Self {
        self.short_help = yes;
        self
    }
}
