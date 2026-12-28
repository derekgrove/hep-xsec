//! Value hashes for `__hash__`: equal objects hash alike in every process and on every platform.

use serde_json::Value;

/// FNV-1a over a tagged, length-prefixed encoding of the hashed fields.
pub struct Hasher(u64);

impl Hasher {
    fn bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u64::from(byte);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn len(&mut self, len: usize) {
        self.bytes(&(len as u64).to_le_bytes());
    }
}

pub trait Hashed {
    fn feed(&self, hasher: &mut Hasher);
}

/// The `__hash__` of an object of class `class` with these fields.
pub fn hash_fields(class: &str, fields: &[&dyn Hashed]) -> isize {
    let mut hasher = Hasher(0xcbf2_9ce4_8422_2325);
    class.feed(&mut hasher);
    for field in fields {
        field.feed(&mut hasher);
    }
    // Python reserves -1 for errors.
    match hasher.0 as isize {
        -1 => -2,
        hash => hash,
    }
}

/// The `__hash__` of an object that is hashed as its JSON form.
pub fn hash_json(class: &str, json: serde_json::Result<Value>) -> isize {
    hash_fields(class, &[&json.unwrap_or_default()])
}

impl Hashed for bool {
    fn feed(&self, hasher: &mut Hasher) {
        hasher.bytes(&[u8::from(*self)]);
    }
}

impl Hashed for f64 {
    fn feed(&self, hasher: &mut Hasher) {
        // `0.0 == -0.0`, so both must hash alike; so should every NaN.
        let canonical = match *self {
            0.0 => 0.0,
            value if value.is_nan() => Self::NAN,
            value => value,
        };
        hasher.bytes(&canonical.to_bits().to_le_bytes());
    }
}

impl Hashed for &str {
    fn feed(&self, hasher: &mut Hasher) {
        hasher.len(self.len());
        hasher.bytes(self.as_bytes());
    }
}

impl Hashed for String {
    fn feed(&self, hasher: &mut Hasher) {
        self.as_str().feed(hasher);
    }
}

impl<T: Hashed> Hashed for Option<T> {
    fn feed(&self, hasher: &mut Hasher) {
        self.is_some().feed(hasher);
        if let Some(value) = self {
            value.feed(hasher);
        }
    }
}

impl<T: Hashed> Hashed for Vec<T> {
    fn feed(&self, hasher: &mut Hasher) {
        hasher.len(self.len());
        for item in self {
            item.feed(hasher);
        }
    }
}

impl Hashed for Value {
    fn feed(&self, hasher: &mut Hasher) {
        match self {
            Self::Null => hasher.bytes(&[0]),
            Self::Bool(value) => {
                hasher.bytes(&[1]);
                value.feed(hasher);
            }
            Self::Number(number) => {
                if let Some(value) = number.as_i64() {
                    hasher.bytes(&[2]);
                    hasher.bytes(&value.to_le_bytes());
                } else if let Some(value) = number.as_u64() {
                    hasher.bytes(&[3]);
                    hasher.bytes(&value.to_le_bytes());
                } else {
                    hasher.bytes(&[4]);
                    number.as_f64().unwrap_or(f64::NAN).feed(hasher);
                }
            }
            Self::String(value) => {
                hasher.bytes(&[6]);
                value.feed(hasher);
            }
            Self::Array(items) => {
                hasher.bytes(&[7]);
                items.feed(hasher);
            }
            Self::Object(map) => {
                hasher.bytes(&[8]);
                hasher.len(map.len());
                let mut entries: Vec<(&String, &Self)> = map.iter().collect();
                entries.sort_unstable_by_key(|(key, _)| *key);
                for (key, value) in entries {
                    key.feed(hasher);
                    value.feed(hasher);
                }
            }
        }
    }
}
