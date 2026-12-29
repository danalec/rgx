// SPDX-License-Identifier: AGPL-3.0-only

//! Extension-based file-type classification for `-t`/`-T` filters and `.rgxrc`.
//!
//! Mirrors ripgrep's default type table (`--type-add` extends it, `--type-clear`
//! resets it). Unrecognized or missing extensions return `None` and defer to the
//! optional magic-byte classifier when `adapters-inspect` is enabled.

use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct TypeEntry {
    pub name: String,
    pub exts: Vec<String>,
}

/// File-type registry and lowercased extension-to-type reverse index.
#[derive(Debug, Clone, Default)]
pub struct TypeDb {
    types: Vec<TypeEntry>,
    by_ext: HashMap<String, String>,
}

impl TypeDb {
    /// Builds the default ripgrep-compatible file-type table.
    pub fn with_defaults() -> Self {
        let defaults: &[(&str, &[&str])] = &[
            ("ada", &["ada", "adb", "ads"]),
            ("asciidoc", &["adoc", "asciidoc"]),
            ("asm", &["asm", "s"]),
            ("awk", &["awk"]),
            ("batch", &["bat", "cmd"]),
            ("bicep", &["bicep"]),
            ("bmp", &["bmp"]),
            ("bzip2", &["bz2"]),
            ("c", &["c", "h"]),
            ("cabal", &["cabal"]),
            ("cbor", &["cbor"]),
            ("class", &["class"]),
            ("clojure", &["clj", "cljc", "cljs", "cljx"]),
            ("cmake", &["cmake", "CMakeLists.txt"]),
            ("cobol", &["cob", "cbl"]),
            ("config", &["conf", "config", "ini", "properties", "toml"]),
            ("coq", &["coq", "v"]),
            (
                "cpp",
                &["cpp", "cc", "cxx", "hpp", "hh", "hxx", "h++", "c++"],
            ),
            ("crystal", &["cr"]),
            ("csharp", &["cs"]),
            ("cshtml", &["cshtml", "razor"]),
            ("css", &["css", "scss", "sass", "less"]),
            ("csv", &["csv", "tsv"]),
            ("cuda", &["cu", "cuh"]),
            ("d", &["d"]),
            ("dart", &["dart"]),
            ("dex", &["dex"]),
            ("dhall", &["dhall"]),
            ("diff", &["diff", "patch"]),
            ("dockerfile", &["Dockerfile", "dockerfile"]),
            ("dotenv", &[".env"]),
            ("elixir", &["ex", "exs"]),
            ("elf", &["elf"]),
            ("elm", &["elm"]),
            ("emacs", &["el"]),
            ("erlang", &["erl", "hrl"]),
            ("fsharp", &["fs", "fsx", "fsi"]),
            ("fortran", &["f", "f77", "f90", "f95", "for"]),
            ("gif", &["gif"]),
            ("gzip", &["gz"]),
            ("gettext", &["po", "pot", "mo"]),
            ("ghc", &["hs", "lhs"]),
            (
                "glsl",
                &["glsl", "vert", "frag", "geom", "comp", "tesc", "tese"],
            ),
            ("go", &["go"]),
            ("geojson", &["geojson", "topojson"]),
            ("graphql", &["graphql", "gql"]),
            ("graphviz", &["gv"]),
            ("groovy", &["groovy", "gradle"]),
            ("har", &["har"]),
            ("haskell", &["hs"]),
            ("hcl", &["hcl", "tf", "tfvars"]),
            ("html", &["html", "htm", "xhtml"]),
            ("idris", &["idr", "lidr"]),
            ("ini", &["ini"]),
            ("isabelle", &["thy"]),
            ("java", &["java"]),
            ("javascript", &["js", "mjs", "cjs", "jsx"]),
            ("json", &["json", "jsonc", "jsonl", "ndjson"]),
            ("julia", &["jl"]),
            ("kotlin", &["kt", "kts"]),
            ("latex", &["tex", "latex"]),
            ("less", &["less"]),
            ("lisp", &["lisp", "lsp", "cl", "scm"]),
            ("log", &["log"]),
            ("lua", &["lua"]),
            (
                "makefile",
                &["mk", "mak", "makefile", "Makefile", "GNUmakefile"],
            ),
            ("markdown", &["md", "markdown", "mdown", "mkd"]),
            ("matlab", &["m"]),
            ("mint", &["mint"]),
            ("nim", &["nim"]),
            ("nix", &["nix"]),
            ("ocaml", &["ml", "mli"]),
            ("org", &["org"]),
            ("pascal", &["pas", "pp"]),
            ("perl", &["pl", "pm"]),
            ("php", &["php", "php5", "phtml", "phps"]),
            ("po", &["po", "pot"]),
            ("powershell", &["ps1", "psm1", "psd1"]),
            ("protobuf", &["proto"]),
            ("ps", &["ps", "eps"]),
            ("purescript", &["purs"]),
            ("python", &["py", "pyi", "pyw"]),
            ("r", &["r", "R"]),
            ("racket", &["rkt"]),
            ("reasonml", &["re", "rei"]),
            ("reStructuredText", &["rst"]),
            ("ron", &["ron"]),
            ("ruby", &["rb", "rake"]),
            ("rust", &["rs"]),
            ("sarif", &["sarif"]),
            ("sass", &["sass"]),
            ("scala", &["scala", "sc"]),
            ("scheme", &["scm", "ss"]),
            ("scss", &["scss"]),
            ("shell", &["sh", "bash", "zsh", "fish"]),
            ("smalltalk", &["st"]),
            ("sql", &["sql"]),
            ("svelte", &["svelte"]),
            ("swift", &["swift"]),
            ("tcl", &["tcl"]),
            ("tex", &["tex"]),
            ("text", &["txt", "text"]),
            ("toml", &["toml"]),
            ("tsv", &["tsv"]),
            ("typescript", &["ts", "tsx", "cts", "mts"]),
            ("vala", &["vala"]),
            ("vb", &["vb"]),
            ("verilog", &["v", "vh", "sv", "svh"]),
            ("vhdl", &["vhd", "vhdl"]),
            ("vim", &["vim", "vimrc"]),
            ("vue", &["vue"]),
            ("xml", &["xml", "xsl", "xslt", "svg", "xsd", "wsdl"]),
            ("yaml", &["yaml", "yml"]),
            ("zig", &["zig"]),
            ("zsh", &["zsh"]),
            // Formats also matched via magic-byte probing in `walk::TypeFilter`.
            ("7z", &["7z"]),
            ("asf", &["asf", "wmv", "wma", "wm"]),
            ("blender", &["blend"]),
            ("cfb", &["doc", "dot", "xls", "ppt", "msg", "vsd"]),
            ("elf", &[]),
            ("flac", &["flac"]),
            ("hdf5", &["h5", "hdf5"]),
            ("ico", &["ico"]),
            ("jpeg", &["jpg", "jpeg"]),
            ("macho", &[]),
            ("midi", &["mid", "midi"]),
            ("mp3", &["mp3"]),
            ("mpeg-ts", &["m2ts"]),
            ("ogg", &["ogg", "ogv", "oga", "opus"]),
            ("pdf", &["pdf"]),
            ("png", &["png"]),
            ("psd", &["psd"]),
            ("rar", &["rar"]),
            ("sqlite", &["sqlite", "sqlite3", "db"]),
            ("tiff", &["tif", "tiff"]),
            ("wasm", &["wasm"]),
            ("webp", &["webp"]),
            ("wmf", &["wmf"]),
            ("xz", &["xz"]),
            ("zstd", &["zst"]),
            ("minified", &["min.js", "min.css"]),
            ("generated", &["generated.go", "generated.rs"]),
        ];
        let mut db = TypeDb::default();
        for (name, exts) in defaults {
            db.add(name, exts);
        }
        db
    }

    /// Registers a new type or appends extensions to an existing type (last add wins in `by_ext`).
    pub fn add(&mut self, name: &str, exts: &[&str]) -> &mut Self {
        let pos = self.types.iter().position(|t| t.name == name);
        let new_exts: Vec<String> = exts.iter().map(|e| normalize_ext(e)).collect();
        if let Some(idx) = pos {
            let entry = &mut self.types[idx];
            for ext in &new_exts {
                if !entry.exts.contains(ext) {
                    entry.exts.push(ext.clone());
                }
            }
        } else {
            self.types.push(TypeEntry {
                name: name.to_string(),
                exts: new_exts,
            });
        }
        for ext in &self.types[self.types.iter().position(|t| t.name == name).unwrap()].exts {
            self.by_ext.insert(ext.clone(), name.to_string());
        }
        self
    }

    pub fn clear(&mut self) -> &mut Self {
        self.types.clear();
        self.by_ext.clear();
        self
    }

    /// Classifies a filename by exact basename first, then from most-specific to
    /// least-specific dotted suffix (e.g. `bundle.min.js` -> `minified`).
    pub fn classify_name(&self, name: &str) -> Option<&str> {
        let lower_name: std::borrow::Cow<'_, str> = if name.bytes().any(|b| b.is_ascii_uppercase())
        {
            std::borrow::Cow::Owned(name.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(name)
        };
        if let Some(t) = self.by_ext.get(lower_name.as_ref()) {
            return Some(t.as_str());
        }
        for ext in rgx_core::extension_candidates(name) {
            if let Some(t) = self.by_ext.get(ext.as_ref()) {
                return Some(t.as_str());
            }
        }
        None
    }

    /// Returns the registered extension/basename patterns for `name` (resolving aliases).
    pub fn patterns_of(&self, name: &str) -> Option<&[String]> {
        let canonical = self.resolve(name)?;
        self.types
            .iter()
            .find(|t| t.name == canonical)
            .map(|t| t.exts.as_slice())
    }

    /// Sorted list of canonical type names for `--type-list`.
    pub fn type_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.types.iter().map(|t| t.name.as_str()).collect();
        names.sort_unstable();
        names
    }

    pub fn has_type(&self, name: &str) -> bool {
        self.resolve(name).is_some()
    }

    /// Resolves `name` (or a ripgrep alias) to an active canonical type name.
    pub fn resolve<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        if self.types.iter().any(|t| t.name == name) {
            return Some(name);
        }
        ALIASES
            .iter()
            .find(|(alias, _)| *alias == name)
            .map(|(_, target)| *target)
            .filter(|target| self.types.iter().any(|t| t.name == *target))
    }
}

/// Ripgrep short-name aliases mapped to canonical `TypeDb` names.
const ALIASES: &[(&str, &str)] = &[
    ("cs", "csharp"),
    ("docker", "dockerfile"),
    ("hs", "haskell"),
    ("js", "javascript"),
    ("jl", "julia"),
    ("make", "makefile"),
    ("md", "markdown"),
    ("ml", "ocaml"),
    ("purs", "purescript"),
    ("py", "python"),
    ("rst", "reStructuredText"),
    ("sh", "shell"),
    ("ts", "typescript"),
    ("txt", "text"),
    ("vimscript", "vim"),
];

fn normalize_ext(ext: &str) -> String {
    let trimmed = ext.strip_prefix('.').unwrap_or(ext);
    trimmed.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_known_extensions() {
        let db = TypeDb::with_defaults();
        assert_eq!(db.classify_name("foo.rs"), Some("rust"));
        assert_eq!(db.classify_name("FOO.RS"), Some("rust"));
        assert_eq!(db.classify_name("main.py"), Some("python"));
        assert_eq!(db.classify_name("c.ts"), Some("typescript"));
        assert_eq!(db.classify_name("bundle.min.js"), Some("minified"));
        assert_eq!(db.classify_name("styles.min.css"), Some("minified"));
        assert_eq!(db.classify_name("api.generated.rs"), Some("generated"));
    }

    #[test]
    fn classify_basenames_for_special_files() {
        let db = TypeDb::with_defaults();
        assert_eq!(db.classify_name("Dockerfile"), Some("dockerfile"));
        assert_eq!(db.classify_name("Makefile"), Some("makefile"));
    }

    #[test]
    fn classify_unknown_returns_none() {
        let db = TypeDb::with_defaults();
        assert_eq!(db.classify_name("foo.xyz"), None);
        assert_eq!(db.classify_name("README"), None);
    }

    #[test]
    fn add_extends_existing() {
        let mut db = TypeDb::with_defaults();
        db.add("rust", &["rs2"]);
        assert_eq!(db.classify_name("foo.rs2"), Some("rust"));
        assert_eq!(db.classify_name("foo.rs"), Some("rust"));
    }

    #[test]
    fn a_type_is_made_of_its_patterns() {
        let db = TypeDb::with_defaults();
        assert_eq!(db.patterns_of("rust"), Some(&["rs".to_string()][..]));
        let minified = db.patterns_of("minified").unwrap();
        assert!(minified.contains(&"min.js".to_string()));
        let javascript = db.patterns_of("javascript").unwrap();
        assert!(javascript.contains(&"js".to_string()));
        assert!(db.patterns_of("nosuchtype").is_none());
    }

    #[test]
    fn the_most_specific_pattern_names_the_type() {
        let db = TypeDb::with_defaults();
        assert_eq!(db.classify_name("bundle.min.js"), Some("minified"));
        assert_eq!(db.classify_name("api.generated.rs"), Some("generated"));
        assert_eq!(db.classify_name("thing.xyz"), None);
    }

    #[test]
    fn an_alias_is_another_name_for_the_type() {
        let db = TypeDb::with_defaults();
        assert!(db.has_type("js"));
        assert_eq!(db.resolve("js"), Some("javascript"));
        assert_eq!(db.resolve("javascript"), Some("javascript"));
        assert_eq!(db.patterns_of("js"), db.patterns_of("javascript"));
        assert!(!db.has_type("nosuchtype"));
        assert_eq!(db.resolve("nosuchtype"), None);
    }

    #[test]
    fn clear_resets_everything() {
        let mut db = TypeDb::with_defaults();
        db.clear();
        assert!(db.classify_name("foo.rs").is_none());
    }

    #[test]
    fn type_names_includes_defaults() {
        let db = TypeDb::with_defaults();
        let names = db.type_names();
        assert!(names.contains(&"rust"));
        assert!(names.contains(&"python"));
        assert!(names.contains(&"markdown"));
    }
}
