use crate::error::LtgError;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
use serde_json::{Map, Number, Value};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024; // 5 MiB
pub const MAX_JSON_DEPTH: usize = 32;

pub fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Result<String, LtgError> {
    let display = path.display().to_string();
    let meta = std::fs::metadata(path)
        .map_err(|e| LtgError::io(&display, format!("cannot stat file: {e}")))?;
    if !meta.is_file() {
        return Err(LtgError::io(&display, "path is not a regular file"));
    }
    if meta.len() > max_bytes {
        return Err(LtgError::parse(
            &display,
            format!("file exceeds maximum allowed size ({} > {} bytes)", meta.len(), max_bytes),
        ));
    }

    let file =
        File::open(path).map_err(|e| LtgError::io(&display, format!("cannot open file: {e}")))?;
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| LtgError::io(&display, format!("cannot read file: {e}")))?;

    if (buf.len() as u64) > max_bytes {
        return Err(LtgError::parse(
            &display,
            format!("file grew beyond maximum allowed size ({max_bytes} bytes)"),
        ));
    }

    String::from_utf8(buf)
        .map_err(|e| LtgError::parse(&display, format!("file is not valid UTF-8: {e}")))
}

pub fn parse_strict_json(input: &str, path: &str, max_depth: usize) -> Result<Value, LtgError> {
    if input.as_bytes().len() as u64 > MAX_FILE_BYTES {
        return Err(LtgError::parse(
            path,
            format!("JSON input exceeds maximum allowed size ({MAX_FILE_BYTES} bytes)"),
        ));
    }
    if input.starts_with('\u{feff}') {
        return Err(LtgError::parse(
            path,
            "unexpected UTF-8 BOM at start of JSON document",
        ));
    }

    let mut de = serde_json::Deserializer::from_str(input);
    let seed = StrictValueSeed {
        depth: 0,
        max_depth,
        json_path: "$".to_string(),
    };
    let value = seed
        .deserialize(&mut de)
        .map_err(|e| LtgError::parse(path, e.to_string()))?;
    de.end()
        .map_err(|e| LtgError::parse(path, format!("trailing data after JSON value: {e}")))?;
    Ok(value)
}

struct StrictValueSeed {
    depth: usize,
    max_depth: usize,
    json_path: String,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValueSeed {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E>
    where
        E: de::Error,
    {
        let num = Number::from_f64(value)
            .ok_or_else(|| de::Error::custom(format!("non-finite number at {}", self.json_path)))?;
        Ok(Value::Number(num))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > self.max_depth {
            return Err(de::Error::custom(format!(
                "JSON nesting depth exceeds maximum {} at {}",
                self.max_depth, self.json_path
            )));
        }
        let mut values = Vec::new();
        let mut idx = 0usize;
        while let Some(elem) = seq.next_element_seed(StrictValueSeed {
            depth: next_depth,
            max_depth: self.max_depth,
            json_path: format!("{}[{}]", self.json_path, idx),
        })? {
            values.push(elem);
            idx += 1;
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > self.max_depth {
            return Err(de::Error::custom(format!(
                "JSON nesting depth exceeds maximum {} at {}",
                self.max_depth, self.json_path
            )));
        }
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate object key '{}' at {}",
                    key, self.json_path
                )));
            }
            let val = map.next_value_seed(StrictValueSeed {
                depth: next_depth,
                max_depth: self.max_depth,
                json_path: format!("{}.{}", self.json_path, key),
            })?;
            values.insert(key, val);
        }
        Ok(Value::Object(values))
    }
}
