//! Conversion of Python arguments, and of JSON to Python objects.

use std::collections::BTreeMap;

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyMapping};
use serde_json::Value;

use crate::error::{Error, Result};

/// The option called `raw`, in any case. `expected` lists the names to suggest otherwise.
pub fn choice<T, const N: usize>(
    what: &str,
    raw: &str,
    expected: &str,
    options: [(&str, T); N],
) -> Result<T> {
    let found = options
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(raw));
    found.map(|(_, option)| option).ok_or_else(|| {
        let raw = raw.to_ascii_lowercase();
        Error::invalid_value(format!("invalid {what} '{raw}' (expected {expected})"))
    })
}

/// The `**params` of a lookup.
pub fn lookup_params(params: Option<&Bound<'_, PyDict>>) -> PyResult<BTreeMap<String, f64>> {
    params.map_or_else(|| Ok(BTreeMap::new()), |params| params.extract())
}

/// Any mapping from `str` to `str`.
pub fn string_map(mapping: &Bound<'_, PyAny>) -> PyResult<BTreeMap<String, String>> {
    let items = mapping.cast::<PyMapping>()?.items()?;
    items.iter().map(|item| item.extract()).collect()
}

pub fn json_to_py<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Value::Null => py.None().into_bound(py),
        Value::Bool(value) => value.into_pyobject(py)?.to_owned().into_any(),
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                value.into_pyobject(py)?.into_any()
            } else if let Some(value) = number.as_u64() {
                value.into_pyobject(py)?.into_any()
            } else {
                number.as_f64().into_pyobject(py)?.into_any()
            }
        }
        Value::String(text) => text.into_pyobject(py)?.into_any(),
        Value::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(json_to_py(py, item)?)?;
            }
            list.into_any()
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (key, item) in map {
                dict.set_item(key, json_to_py(py, item)?)?;
            }
            dict.into_any()
        }
    })
}
