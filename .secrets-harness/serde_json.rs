//! Minimal serde_json stub for the offline verification harness.
pub type Result<T> = std::result::Result<T, std::io::Error>;
pub type Map = std::collections::BTreeMap<String, Value>;
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Value>),
    Object(Map),
}
impl Value {
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text),
            _ => None,
        }
    }
}
impl std::ops::Index<&str> for Value {
    type Output = Value;
    fn index(&self, key: &str) -> &Value {
        match self {
            Value::Object(map) => map.get(key).unwrap_or(&Value::Null),
            _ => &Value::Null,
        }
    }
}
pub fn to_vec_pretty<T: std::fmt::Debug + ?Sized>(value: &T) -> Result<Vec<u8>> {
    Ok(format!("{value:?}").into_bytes())
}
pub trait JsonValue {
    fn to_json(self) -> Value;
}
impl serde::Serialize for Value {}
impl JsonValue for &str {
    fn to_json(self) -> Value {
        Value::String(self.to_string())
    }
}
impl JsonValue for String {
    fn to_json(self) -> Value {
        Value::String(self)
    }
}
impl JsonValue for bool {
    fn to_json(self) -> Value {
        Value::Bool(self)
    }
}
impl JsonValue for i32 {
    fn to_json(self) -> Value {
        Value::Number(self as f64)
    }
}
impl JsonValue for u64 {
    fn to_json(self) -> Value {
        Value::Number(self as f64)
    }
}
impl JsonValue for f64 {
    fn to_json(self) -> Value {
        Value::Number(self)
    }
}
#[macro_export]
macro_rules! json {
    ({ $( $key:literal : $value:tt ),* $( , )? }) => {{
        let mut map = $crate::Map::new();
        $( map.insert($key.to_string(), $crate::json!($value)); )*
        $crate::Value::Object(map)
    }};
    ([ $( $value:tt ),* $( , )? ]) => {{
        $crate::Value::Array(vec![ $( $crate::json!($value) ),* ])
    }};
    ($value:expr) => {
        $crate::JsonValue::to_json($value)
    };
}