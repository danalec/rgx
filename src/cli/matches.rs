// SPDX-License-Identifier: AGPL-3.0-only

//! Parsed CLI argument matches.

use std::boxed::Box;
use std::collections::BTreeMap;
use std::string::{String, ToString};
use std::vec::Vec;

#[derive(Debug, Clone)]
pub struct ArgValue {
    pub occurrences: usize,
    pub values: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ArgMatches {
    pub args: BTreeMap<String, ArgValue>,
    /// Argument values in argv appearance order (preserves relative order across `-t` and `-T`).
    pub order: Vec<(String, String)>,
    pub subcommand: Option<(String, Box<ArgMatches>)>,
}

impl ArgMatches {
    pub fn new() -> Self {
        Self {
            args: BTreeMap::new(),
            order: Vec::new(),
            subcommand: None,
        }
    }

    pub fn values_in_order(&self, names: &[&str]) -> Vec<(&str, &str)> {
        self.order
            .iter()
            .filter(|(name, _)| names.contains(&name.as_str()))
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect()
    }

    pub fn is_present(&self, name: &str) -> bool {
        self.args.get(name).is_some_and(|v| v.occurrences > 0)
    }

    pub fn value_of(&self, name: &str) -> Option<&str> {
        self.args
            .get(name)
            .and_then(|v| v.values.last().map(|s| s.as_str()))
    }

    pub fn values_of(&self, name: &str) -> Option<&[String]> {
        self.args.get(name).map(|v| v.values.as_slice())
    }

    #[allow(dead_code)]
    pub fn count(&self, name: &str) -> usize {
        self.args.get(name).map(|v| v.occurrences).unwrap_or(0)
    }

    #[allow(dead_code)]
    pub fn subcommand(&self) -> Option<&(String, Box<ArgMatches>)> {
        self.subcommand.as_ref()
    }

    #[allow(dead_code)]
    pub fn subcommand_name(&self) -> Option<&str> {
        self.subcommand.as_ref().map(|(name, _)| name.as_str())
    }

    #[allow(dead_code)]
    pub fn subcommand_matches(&self) -> Option<&ArgMatches> {
        self.subcommand
            .as_ref()
            .map(|(_, matches)| matches.as_ref())
    }

    pub fn insert_flag(&mut self, name: &str) {
        if let Some(v) = self.args.get_mut(name) {
            v.occurrences += 1;
        } else {
            self.args.insert(
                name.to_string(),
                ArgValue {
                    occurrences: 1,
                    values: Vec::new(),
                },
            );
        }
        self.order.push((name.to_string(), String::new()));
    }

    pub fn insert_default(&mut self, name: &str, value: String) {
        if let Some(v) = self.args.get_mut(name) {
            v.values.push(value);
            v.occurrences += 1;
        } else {
            self.args.insert(
                name.to_string(),
                ArgValue {
                    occurrences: 1,
                    values: std::vec![value],
                },
            );
        }
    }

    pub fn insert_value(&mut self, name: &str, value: String) {
        if let Some(v) = self.args.get_mut(name) {
            v.values.push(value.clone());
            v.occurrences += 1;
        } else {
            self.args.insert(
                name.to_string(),
                ArgValue {
                    occurrences: 1,
                    values: std::vec![value.clone()],
                },
            );
        }
        self.order.push((name.to_string(), value));
    }

    pub fn set_subcommand(&mut self, name: String, matches: ArgMatches) {
        self.subcommand = Some((name, Box::new(matches)));
    }
}

impl Default for ArgMatches {
    fn default() -> Self {
        Self::new()
    }
}
