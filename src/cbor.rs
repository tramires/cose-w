use std::convert::TryFrom;
use std::convert::TryInto;
use std::str;
pub(crate) const CBOR_NULL: u8 = 246;
pub(crate) const CBOR_FALSE: u8 = 244;
pub(crate) const CBOR_TRUE: u8 = 245;
const CBOR_MAX: u8 = 24;
const MAJOR_POS: u8 = 0;
const MAJOR_NEG: u8 = 32;
const MAJOR_O: u8 = 160;
const MAJOR_A: u8 = 128;
const MAJOR_T: u8 = 96;
const MAJOR_B: u8 = 64;
const MAJOR_TAG: u8 = 192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    UInt,
    NInt,
    Bytes,
    Text,
    Array,
    Map,
    Tag,
    Bool,
    Null,
    Other,
}

impl Type {
    fn of(byte: u8) -> Type {
        match byte >> 5 {
            0 => Type::UInt,
            1 => Type::NInt,
            2 => Type::Bytes,
            3 => Type::Text,
            4 => Type::Array,
            5 => Type::Map,
            6 => Type::Tag,
            _ => match byte {
                CBOR_FALSE | CBOR_TRUE => Type::Bool,
                CBOR_NULL => Type::Null,
                _ => Type::Other,
            },
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Eof,
    UnexpectedType(Type),
    InvalidUtf8,
    Overflow,
}

impl std::error::Error for Error {}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Eof => f.write_str("unexpected end of CBOR input"),
            Error::UnexpectedType(t) => write!(f, "unexpected CBOR type {:?}", t),
            Error::InvalidUtf8 => f.write_str("CBOR text is not valid UTF-8"),
            Error::Overflow => f.write_str("CBOR integer out of range"),
        }
    }
}

pub(crate) struct Encoder {
    encoded: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Encoder {
        Encoder {
            encoded: Vec::new(),
        }
    }

    pub fn major_ai(&mut self, v: usize, major: u8) {
        if v < CBOR_MAX.into() {
            self.encoded.push(major + v as u8);
        } else {
            let add_info: Vec<u8>;
            let major_u8 = major + CBOR_MAX;
            if v <= u8::MAX.into() {
                add_info = (v as u8).to_be_bytes().to_vec();
                self.encoded.push(major_u8);
            } else if v <= u16::MAX.into() {
                self.encoded.push(major_u8 + 1);
                add_info = (v as u16).to_be_bytes().to_vec();
            } else if v <= u32::MAX.try_into().unwrap() {
                self.encoded.push(major_u8 + 2);
                add_info = (v as u32).to_be_bytes().to_vec();
            } else {
                self.encoded.push(major_u8 + 3);
                add_info = (v as u64).to_be_bytes().to_vec();
            }
            self.encoded = [&self.encoded[..], &add_info].concat();
        }
    }
    pub fn object(&mut self, len: usize) {
        self.major_ai(len, MAJOR_O);
    }
    pub fn array(&mut self, len: usize) {
        self.major_ai(len, MAJOR_A);
    }
    pub fn text(&mut self, v: &str) {
        let len = v.len();
        self.major_ai(len, MAJOR_T);
        self.encoded = [&self.encoded[..], &v.as_bytes()].concat();
    }
    pub fn bytes(&mut self, v: &[u8]) {
        let len = v.len();
        self.major_ai(len, MAJOR_B);
        self.encoded = [&self.encoded[..], v].concat();
    }
    pub fn u32(&mut self, v: u32) {
        self.major_ai(v as usize, MAJOR_POS);
    }
    pub fn i32(&mut self, v: i32) {
        if v >= 0 {
            self.major_ai(v as usize, MAJOR_POS);
        } else {
            self.major_ai((-1 - v) as usize, MAJOR_NEG);
        }
    }
    pub fn tag(&mut self, v: u64) {
        self.major_ai(v as usize, MAJOR_TAG);
    }
    pub fn null(&mut self) {
        self.encoded.push(CBOR_NULL);
    }
    pub fn bool(&mut self, v: bool) {
        if v {
            self.encoded.push(CBOR_TRUE);
        } else {
            self.encoded.push(CBOR_FALSE);
        }
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.encoded
    }
}

pub(crate) struct Decoder {
    encoded: Vec<u8>,
    index: usize,
}

impl Decoder {
    pub fn new(bytes: Vec<u8>) -> Decoder {
        Decoder {
            encoded: bytes,
            index: 0,
        }
    }

    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let start = self.index;
        let end = start
            .checked_add(n)
            .filter(|&e| e <= self.encoded.len())
            .ok_or(Error::Eof)?;
        self.index = end;
        Ok(&self.encoded[start..end])
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Eof)
    }

    pub fn skip(&mut self) {
        self.index += 1;
    }

    pub fn peek(&self) -> Result<Type, Error> {
        self.encoded
            .get(self.index)
            .map(|&b| Type::of(b))
            .ok_or(Error::Eof)
    }

    pub fn major_ai(&mut self, major: u8) -> Result<u64, Error> {
        if self.index >= self.encoded.len() {
            return Err(Error::Eof);
        }
        let first_byte = self.encoded[self.index];
        let major_u8 = major + CBOR_MAX;
        if first_byte >= major && first_byte < major_u8 {
            self.index += 1;
            Ok((first_byte - major) as u64)
        } else if first_byte >= major_u8 && first_byte <= major_u8 + 3 {
            self.index += 1;
            let ai = first_byte - (major_u8);
            if ai == 0 {
                Ok(u8::from_be_bytes(self.take_array()?) as u64)
            } else if ai == 1 {
                Ok(u16::from_be_bytes(self.take_array()?) as u64)
            } else if ai == 2 {
                Ok(u32::from_be_bytes(self.take_array()?) as u64)
            } else {
                Ok(u64::from_be_bytes(self.take_array()?))
            }
        } else {
            Err(Error::UnexpectedType(Type::of(first_byte)))
        }
    }
    pub fn object(&mut self) -> Result<usize, Error> {
        usize::try_from(self.major_ai(MAJOR_O)?).map_err(|_| Error::Overflow)
    }
    pub fn array(&mut self) -> Result<usize, Error> {
        usize::try_from(self.major_ai(MAJOR_A)?).map_err(|_| Error::Overflow)
    }
    pub fn text(&mut self) -> Result<String, Error> {
        let size = usize::try_from(self.major_ai(MAJOR_T)?).map_err(|_| Error::Overflow)?;
        let text = str::from_utf8(self.take(size)?).map_err(|_| Error::InvalidUtf8)?;
        Ok(text.to_string())
    }
    pub fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        let size = usize::try_from(self.major_ai(MAJOR_B)?).map_err(|_| Error::Overflow)?;
        Ok(self.take(size)?.to_vec())
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        u32::try_from(self.major_ai(MAJOR_POS)?).map_err(|_| Error::Overflow)
    }

    pub fn i32(&mut self) -> Result<i32, Error> {
        match self.peek()? {
            Type::UInt => i32::try_from(self.major_ai(MAJOR_POS)?).map_err(|_| Error::Overflow),
            Type::NInt => {
                let n = self.major_ai(MAJOR_NEG)?;
                i32::try_from(n)
                    .ok()
                    .and_then(|n| (-1i32).checked_sub(n))
                    .ok_or(Error::Overflow)
            }
            other => Err(Error::UnexpectedType(other)),
        }
    }

    pub fn tag(&mut self) -> Result<u64, Error> {
        self.major_ai(MAJOR_TAG)
    }

    pub fn bool(&mut self) -> Result<bool, Error> {
        match self.peek()? {
            Type::Bool => {
                let v = self.encoded[self.index] == CBOR_TRUE;
                self.index += 1;
                Ok(v)
            }
            other => Err(Error::UnexpectedType(other)),
        }
    }
    pub fn null(&mut self) -> Result<(), Error> {
        match self.peek()? {
            Type::Null => {
                self.index += 1;
                Ok(())
            }
            other => Err(Error::UnexpectedType(other)),
        }
    }
}
