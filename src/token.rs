use hmac::{Hmac, Mac};
use serde_json::{Number, Value};
use sha2::Sha256;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Token {
    Text([u8; 16]),
    Integer(i64),
    Float(u64),
}

impl Token {
    pub fn derive(key: &[u8; 32], namespace: &str, value: &Value) -> Option<(Self, [u8; 32])> {
        let digest = match value {
            Value::String(text) => digest(key, namespace, b's', text.as_bytes()),
            Value::Number(number) if number.is_i64() || number.is_u64() => {
                digest(key, namespace, b'i', number.to_string().as_bytes())
            }
            Value::Number(number) if number.is_f64() => {
                let value = number.as_f64()?;
                let bits = if value == 0.0 { 0 } else { value.to_bits() };
                digest(key, namespace, b'f', &bits.to_be_bytes())
            }
            _ => return None,
        };
        let first = u64::from_be_bytes(digest[..8].try_into().unwrap());
        let token = match value {
            Value::String(_) => Self::Text(digest[..16].try_into().unwrap()),
            // Keep floating-point replacements finite with an unchanged exponent.
            Value::Number(number) if number.is_f64() => {
                Self::Float(0x3ff0_0000_0000_0000 | (first & ((1 << 52) - 1)))
            }
            // Stay inside the interoperable integer range used by JSON consumers.
            _ => Self::Integer((first & ((1 << 53) - 1)) as i64),
        };
        Some((token, digest))
    }
}

fn digest(key: &[u8; 32], namespace: &str, kind: u8, data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts a 32-byte key");
    mac.update(b"fixture-mask/v1");
    mac.update(&(namespace.len() as u64).to_be_bytes());
    mac.update(namespace.as_bytes());
    mac.update(&[kind]);
    mac.update(data);
    mac.finalize().into_bytes().into()
}

impl From<Token> for Value {
    fn from(token: Token) -> Self {
        match token {
            Token::Text(bytes) => Self::String(format!("fm1_{:032x}", u128::from_be_bytes(bytes))),
            Token::Integer(value) => Self::Number(Number::from(value)),
            Token::Float(bits) => Self::Number(Number::from_f64(f64::from_bits(bits)).unwrap()),
        }
    }
}
