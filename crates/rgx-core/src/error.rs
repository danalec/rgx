// SPDX-License-Identifier: AGPL-3.0-only

//! Type-erased [`Error`], [`Result`], [`Context`] trait, and `bail!` / `decline!` / `anyhow!` macros.
//!
//! `Error` omits `impl core::error::Error` so the blanket `From<E: CoreError>` does not collide
//! with reflexive `From<T> for T`. `{e:#}` renders the full `: `-joined cause chain (used by
//! `rgx_core::process`), and `{e:?}` renders `Caused by:` blocks for `fn main() -> Result<()>`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use core::error::Error as CoreError;
use core::fmt;
use core::result::Result as StdResult;

enum Link {
    Caught(Box<dyn CoreError + Send + Sync>),
    Message(Box<dyn fmt::Display + Send + Sync>),
    // Silent non-match marker propagated via `?` without minting an error note in `process`.
    Decline(Box<dyn fmt::Display + Send + Sync>),
}

impl Link {
    fn describe(&self) -> &dyn fmt::Display {
        match self {
            Link::Caught(e) => e.as_ref(),
            Link::Message(m) => m.as_ref(),
            Link::Decline(m) => m.as_ref(),
        }
    }
}

/// A type-erased error: a head message plus zero or more causes.
pub struct Error {
    head: Link,
    rest: Vec<Link>,
}

impl Error {
    /// Wrap a foreign error.
    pub fn new<E: CoreError + Send + Sync + 'static>(error: E) -> Self {
        Self {
            head: Link::Caught(Box::new(error)),
            rest: Vec::new(),
        }
    }

    /// Build an error from a displayable value with no underlying cause.
    pub fn msg<M: fmt::Display + Send + Sync + 'static>(message: M) -> Self {
        Self {
            head: Link::Message(Box::new(message)),
            rest: Vec::new(),
        }
    }

    /// Build a silent decline ("file is not this format" / "nothing to extract"), causing
    /// `process` to fall through to the next adapter candidate without emitting an error note.
    pub fn decline<M: fmt::Display + Send + Sync + 'static>(message: M) -> Self {
        Self {
            head: Link::Decline(Box::new(message)),
            rest: Vec::new(),
        }
    }

    /// Return `true` if any link in this error chain is a decline.
    pub fn is_decline(&self) -> bool {
        matches!(self.head, Link::Decline(_))
            || self.rest.iter().any(|l| matches!(l, Link::Decline(_)))
    }

    /// Convert this error into a decline with `message` at the head while preserving the cause chain.
    pub fn into_decline<M: fmt::Display + Send + Sync + 'static>(mut self, message: M) -> Self {
        let old_head = core::mem::replace(&mut self.head, Link::Decline(Box::new(message)));
        self.rest.insert(0, old_head);
        self
    }

    /// The underlying error, when the head is a real `core::error::Error`
    /// rather than a bare message.
    pub fn as_std(&self) -> Option<&(dyn CoreError + Send + Sync + 'static)> {
        match &self.head {
            Link::Caught(e) => Some(e.as_ref()),
            Link::Message(_) | Link::Decline(_) => None,
        }
    }

    /// Attach a foreign cause beneath this message. The message stays the
    /// head, because that is what `.lines().next()` keeps.
    fn with_cause<E: CoreError + Send + Sync + 'static>(mut self, cause: E) -> Self {
        self.rest.push(Link::Caught(Box::new(cause)));
        self
    }

    /// Attach an existing `Error` beneath this message, flattening its own
    /// chain so `{e:#}` still reads outermost-first.
    fn with_error(mut self, cause: Error) -> Self {
        self.rest.push(cause.head);
        self.rest.extend(cause.rest);
        self
    }

    /// Attach context to an error that already exists, pushing it to the
    /// front of the chain. Inherent, so it works without importing
    /// [`Context`] — `anyhow` has the same inherent method.
    pub fn context<C>(self, message: C) -> Self
    where
        C: fmt::Display + Send + Sync + 'static,
    {
        let mut rest = Vec::with_capacity(self.rest.len() + 1);
        rest.push(self.head);
        rest.extend(self.rest);
        Self {
            head: Link::Message(Box::new(message)),
            rest,
        }
    }

    fn chain_texts(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut push = |link: &Link| match link {
            Link::Message(m) => out.push(m.to_string()),
            Link::Decline(m) => out.push(m.to_string()),
            Link::Caught(e) => {
                out.push(e.to_string());
                let mut src = e.source();
                while let Some(c) = src {
                    out.push(c.to_string());
                    src = c.source();
                }
            }
        };
        push(&self.head);
        for link in &self.rest {
            push(link);
        }
        out
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !f.alternate() {
            return fmt::Display::fmt(self.head.describe(), f);
        }
        // anyhow's alternate: the entire chain, joined with ": ".
        for (i, text) in self.chain_texts().iter().enumerate() {
            if i == 0 {
                f.write_str(text)?;
            } else {
                write!(f, ": {text}")?;
            }
        }
        Ok(())
    }
}

/// anyhow-shaped: the message, then a `Caused by:` block.
///
/// This is what `fn main() -> Result<()>` prints. Delegating to `Display`
/// would drop the cause chain on every CLI failure.
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.head.describe(), f)?;
        let chain = self.chain_texts();
        let causes = &chain[1..];
        if causes.is_empty() {
            return Ok(());
        }
        f.write_str("\n\nCaused by:")?;
        // anyhow numbers the entries only when there is more than one; a
        // single cause is printed bare.
        let multiple = causes.len() > 1;
        for (n, text) in causes.iter().enumerate() {
            f.write_str("\n    ")?;
            if multiple {
                write!(f, "{n}: ")?;
            }
            f.write_str(text)?;
        }
        Ok(())
    }
}

impl<E> From<E> for Error
where
    E: CoreError + Send + Sync + 'static,
{
    fn from(error: E) -> Self {
        Self::new(error)
    }
}

/// `rgx` result alias, defaulting to [`Error`].
pub type Result<T, E = Error> = StdResult<T, E>;

/// Attach context messages to `Result` or `Option` values.
pub trait Context<T> {
    type Output;

    /// Attach a context message eagerly.
    fn context<C>(self, context: C) -> Self::Output
    where
        C: fmt::Display + Send + Sync + 'static;

    /// Attach a context message computed lazily on error.
    fn with_context<C, D>(self, f: C) -> Self::Output
    where
        C: FnOnce() -> D,
        D: fmt::Display + Send + Sync + 'static;

    /// Convert an error or `None` into a silent adapter decline with `context`.
    fn decline_context<C>(self, context: C) -> Self::Output
    where
        C: fmt::Display + Send + Sync + 'static;
}

impl<T, E> Context<T> for StdResult<T, E>
where
    E: CoreError + Send + Sync + 'static,
{
    type Output = Result<T>;

    fn context<C>(self, context: C) -> Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
    {
        self.map_err(|error| Error::msg(context).with_cause(error))
    }

    fn with_context<C, D>(self, f: C) -> Result<T>
    where
        C: FnOnce() -> D,
        D: fmt::Display + Send + Sync + 'static,
    {
        self.map_err(|error| Error::msg(f()).with_cause(error))
    }

    fn decline_context<C>(self, context: C) -> Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
    {
        self.map_err(|error| Error::new(error).into_decline(context))
    }
}

impl<T> Context<T> for StdResult<T, Error> {
    type Output = Result<T>;

    fn context<C>(self, context: C) -> Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
    {
        self.map_err(|error| Error::msg(context).with_error(error))
    }

    fn with_context<C, D>(self, f: C) -> Result<T>
    where
        C: FnOnce() -> D,
        D: fmt::Display + Send + Sync + 'static,
    {
        self.map_err(|error| Error::msg(f()).with_error(error))
    }

    fn decline_context<C>(self, context: C) -> Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
    {
        self.map_err(|error| error.into_decline(context))
    }
}

impl<T> Context<T> for Option<T> {
    type Output = Result<T>;

    fn context<C>(self, context: C) -> Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
    {
        self.ok_or_else(|| Error::msg(context))
    }

    fn with_context<C, D>(self, f: C) -> Result<T>
    where
        C: FnOnce() -> D,
        D: fmt::Display + Send + Sync + 'static,
    {
        self.ok_or_else(|| Error::msg(f()))
    }

    fn decline_context<C>(self, context: C) -> Result<T>
    where
        C: fmt::Display + Send + Sync + 'static,
    {
        self.ok_or_else(|| Error::decline(context))
    }
}

/// Return early with an error.
///
/// ```
/// # use rgx_core::bail;
/// # fn f(n: u32) -> rgx_core::Result<()> {
/// if n > 10 { bail!("n too large: {n}"); }
/// # Ok(()) }
/// ```
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return ::core::result::Result::Err($crate::anyhow!($($arg)*))
    };
}

/// Return early with a silent adapter decline (falls through to the next candidate without
/// emitting an error note).
///
/// ```ignore
/// if data.starts_with(b"PK\x03\x04") { bail!("zip: corrupt central directory"); }
/// if !looks_like_ours(data) { decline!("not our format"); }
/// ```
#[macro_export]
macro_rules! decline {
    ($msg:literal $(,)?) => {
        return ::core::result::Result::Err($crate::error::Error::decline($crate::format!($msg)))
    };
    ($err:expr $(,)?) => {{
        let value = $err;
        return ::core::result::Result::Err($crate::error::Error::decline(value))
    }};
    ($fmt:expr, $($arg:tt)+) => {
        return ::core::result::Result::Err(
            $crate::error::Error::decline($crate::format!($fmt, $($arg)+))
        )
    };
}

/// Construct an [`Error`] from a format string or an error/display value.
#[macro_export]
macro_rules! anyhow {
    ($msg:literal $(,)?) => {
        $crate::error::Error::msg($crate::format!($msg))
    };
    ($err:expr $(,)?) => {{
        #[allow(unused_imports)]
        use $crate::error::{AdhocKind as _, TraitKind as _};
        let value = $err;
        // Autoref specialization: `TraitKind` (on `E: CoreError`) wins over `AdhocKind` (on `&T`).
        (&value).rgx_error_kind().new(value)
    }};
    ($fmt:expr, $($arg:tt)+) => {
        $crate::error::Error::msg($crate::format!($fmt, $($arg)+))
    };
}

#[doc(hidden)]
pub struct Adhoc;

#[doc(hidden)]
pub trait AdhocKind: Sized {
    #[doc(hidden)]
    fn rgx_error_kind(&self) -> Adhoc {
        Adhoc
    }
}

impl<T> AdhocKind for &T where T: ?Sized + fmt::Display + Send + Sync + 'static {}

#[allow(clippy::new_ret_no_self)]
impl Adhoc {
    #[doc(hidden)]
    #[cold]
    pub fn new<M>(self, message: M) -> Error
    where
        M: fmt::Display + Send + Sync + 'static,
    {
        Error::msg(message)
    }
}

#[doc(hidden)]
pub struct Trait;

#[doc(hidden)]
pub trait TraitKind: Sized {
    #[doc(hidden)]
    fn rgx_error_kind(&self) -> Trait {
        Trait
    }
}

impl<E> TraitKind for E where E: CoreError + Send + Sync + 'static {}

#[allow(clippy::new_ret_no_self)] // see `impl Adhoc`
impl Trait {
    #[doc(hidden)]
    #[cold]
    pub fn new<E>(self, error: E) -> Error
    where
        E: CoreError + Send + Sync + 'static,
    {
        Error::new(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The typed chain (`From`, `Context` on `Result`, `as_std`) works
    /// unconditionally via `core::error::Error`, including under
    /// `--no-default-features`.
    mod typed_chain {
        use super::*;
        use core::fmt;

        #[derive(Debug)]
        struct Leaf;
        impl fmt::Display for Leaf {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("root cause")
            }
        }
        impl CoreError for Leaf {}

        #[derive(Debug)]
        struct Middle;
        impl fmt::Display for Middle {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("middle")
            }
        }
        impl CoreError for Middle {
            fn source(&self) -> Option<&(dyn CoreError + 'static)> {
                Some(&Leaf)
            }
        }

        #[test]
        fn alternate_chain_reaches_the_cause() {
            // The contract `rgx_core::process` depends on. A replacement whose
            // two Display forms are identical passes every other test here and
            // silently drops the cause from the corpus.
            let e: Error = Middle.into();
            assert_eq!(e.to_string(), "middle");
            assert_eq!(format!("{e:#}"), "middle: root cause");
        }

        #[test]
        fn debug_renders_the_cause_chain() {
            // `fn main() -> Result<()>` prints through `Termination`, which
            // uses `{:?}`. Collapsing to the top message would make every CLI
            // failure a dead end.
            let r: StdResult<(), Middle> = Err(Middle);
            let e = r.context("bad size").unwrap_err();
            let dbg = format!("{e:?}");
            assert!(dbg.starts_with("bad size"), "{dbg}");
            assert!(dbg.contains("Caused by:"), "{dbg}");
            assert!(dbg.contains("middle"), "{dbg}");
            assert!(dbg.contains("root cause"), "{dbg}");
        }

        #[test]
        fn context_keeps_the_message_outermost() {
            let result: StdResult<(), Middle> = Err(Middle);
            let e = result.context("while reading the table").unwrap_err();
            // `.lines().next()` in process() keeps only this first segment,
            // so the context must be the outermost part of the chain.
            assert_eq!(e.to_string(), "while reading the table");
            assert_eq!(
                format!("{e:#}"),
                "while reading the table: middle: root cause"
            );
        }

        #[test]
        fn context_works_on_an_already_converted_error() {
            // The idiomatic `?` then `.context(..)` pattern. This needs a
            // dedicated impl, because `Error` does not implement `StdError`
            // and so cannot satisfy the generic `Result` impl.
            let inner: Result<u8> = Err(Middle.into());
            let e = inner.context("outer").unwrap_err();
            assert_eq!(e.to_string(), "outer");
            assert_eq!(format!("{e:#}"), "outer: middle: root cause");
        }

        #[test]
        fn context_closure_is_lazy() {
            let mut called = false;
            let ok: StdResult<u8, Middle> = Ok(1);
            let _ = ok.with_context(|| {
                called = true;
                "built"
            });
            assert!(!called, "the message must only be built on the error path");
        }

        #[test]
        fn question_mark_converts_foreign_errors() {
            fn inner() -> StdResult<u8, Leaf> {
                Err(Leaf)
            }
            fn outer() -> Result<u8> {
                Ok(inner()?)
            }
            assert_eq!(outer().unwrap_err().to_string(), "root cause");
        }

        #[test]
        fn anyhow_macro_accepts_literal_and_error() {
            let from_literal: Error = anyhow!("bad tag {:#x}", 0x2f);
            assert_eq!(from_literal.to_string(), "bad tag 0x2f");

            let from_error: Error = anyhow!(Leaf);
            assert_eq!(from_error.to_string(), "root cause");
        }

        #[test]
        fn anyhow_macro_error_arm_survives_a_trailing_comma() {
            let e: Error = anyhow!(Middle,);
            assert_eq!(e.to_string(), "middle");
        }

        #[test]
        fn anyhow_macro_accepts_a_non_error_display_value() {
            let s = String::from("from a string");
            let e: Error = anyhow!(s);
            assert_eq!(e.to_string(), "from a string");
            assert!(e.as_std().is_none(), "a bare message has no cause");

            let e: Error = anyhow!(Middle);
            assert_eq!(e.to_string(), "middle");
            assert!(e.as_std().is_some(), "a real error must keep its cause");
            assert_eq!(format!("{e:#}"), "middle: root cause");
        }
    }

    #[test]
    fn context_works_on_option() {
        let found: Option<u8> = None;
        assert_eq!(
            found.context("no such entry").unwrap_err().to_string(),
            "no such entry"
        );
        let e = found.with_context(|| "no such entry either").unwrap_err();
        assert_eq!(e.to_string(), "no such entry either");
    }

    #[test]
    fn bail_returns_early() {
        fn f(n: u32) -> Result<u32> {
            if n == 0 {
                bail!("n must be non-zero");
            }
            Ok(n)
        }
        assert_eq!(f(7).unwrap(), 7);
        assert_eq!(f(0).unwrap_err().to_string(), "n must be non-zero");
    }
}
