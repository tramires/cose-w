// Macro for getters
macro_rules! getters {
    ($t:ty, clone: $($(#[$doc:meta])* $name:ident -> $ret:ty),* $(,)?) => {
        #[wasm_bindgen]
        impl $t {
        $($(#[$doc])* #[must_use] #[wasm_bindgen(getter)] pub fn $name(&self) -> $ret { self.$name.clone() })*
        }
    };
}

// Macro for internal consts + js exposed enum
macro_rules! cose_ids {
    ($(#[$doc:meta])* $enum:ident { $($name:ident = $value:literal),* $(,)? }) => {
        $(pub const $name: i32 = $value;)*

        $(#[$doc])*
        #[wasm_bindgen]
        #[allow(non_camel_case_types)]
        pub enum $enum {
            $($name = $value),*
        }
    }
}

pub(crate) mod cbor;
pub(crate) mod common;
pub(crate) mod cose_struct;

pub mod agent;
pub mod algs;
pub mod errors;
pub mod headers;
pub mod keys;
pub mod message;
