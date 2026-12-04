//! Enums of fixed text values (codes, reasons, log fields, metric labels).

#[doc(hidden)]
pub mod __private {
    pub use schemars;
    pub use serde;
}

/// Declares an enum whose values each have a fixed text: `as_str`, `Display`, the serialized form
/// and the JSON schema (a string enum) all come from the one list, so they cannot disagree.
///
/// ```
/// kanata_policy::labels! {
///     /// What happened.
///     pub enum Outcome {
///         Done = "done",
///         TimedOut = "timed-out",
///     }
/// }
/// assert_eq!(Outcome::TimedOut.as_str(), "timed-out");
/// assert_eq!(Outcome::parse("done"), Some(Outcome::Done));
/// ```
#[macro_export]
macro_rules! labels {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident = $text:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
        }

        impl $name {
            /// Every value, in declaration order.
            #[allow(dead_code, reason = "not every label set is listed")]
            pub const ALL: &[Self] = &[$(Self::$variant,)+];

            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }

            /// The value with this text.
            #[allow(dead_code, reason = "not every label set is parsed")]
            pub fn parse(text: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == text)
            }
        }

        impl $crate::labels::__private::serde::Serialize for $name {
            fn serialize<S: $crate::labels::__private::serde::Serializer>(
                &self,
                s: S,
            ) -> ::std::result::Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl $crate::labels::__private::schemars::JsonSchema for $name {
            fn schema_name() -> ::std::borrow::Cow<'static, str> {
                ::std::borrow::Cow::Borrowed(stringify!($name))
            }

            fn json_schema(
                _: &mut $crate::labels::__private::schemars::SchemaGenerator,
            ) -> $crate::labels::__private::schemars::Schema {
                $crate::labels::__private::schemars::json_schema!({
                    "type": "string",
                    "enum": [$($text,)+],
                })
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}
