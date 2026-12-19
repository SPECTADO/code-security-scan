//! WebAuthn (passkeys) through `navigator.credentials` (ADR 0013).
//!
//! The server sends WebAuthn options as JSON with base64url binary fields
//! (`PasskeyChallengeResponse.options`, i.e. `{"publicKey": {...}}`). This module turns the binary
//! fields into `ArrayBuffer`s, calls `navigator.credentials.get/create`, and serialises the
//! resulting `PublicKeyCredential` back to JSON with base64url binary fields, the shape the
//! backend (webauthn-rs) expects in `PasskeyFinishRequest.credential`.

use js_sys::{Array, Function, JSON, Promise, Reflect, Uint8Array};
use serde_json::{Map, Value, json};
use wasm_bindgen::{JsCast, JsValue};

use super::base64url;
use super::promise::settle;
pub use super::webauthn_types::PasskeyError;

/// Whether this browser exposes WebAuthn.
pub fn supported() -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    Reflect::get(&window, &JsValue::from_str("PublicKeyCredential"))
        .map(|v| !v.is_undefined())
        .unwrap_or(false)
}

/// `navigator.credentials.get(options)` for login, second factor and re-authentication.
pub async fn get_assertion(options: &Value) -> Result<Value, PasskeyError> {
    let mut options = options.clone();
    let pk = options
        .get_mut("publicKey")
        .ok_or_else(|| PasskeyError::BadOptions("missing publicKey".into()))?;
    let challenge = take_b64(pk, "challenge")?;
    let allow = take_descriptor_ids(pk, "allowCredentials")?;
    let js = to_js(&options)?;
    let pk_js = get(&js, "publicKey")?;
    set(&pk_js, "challenge", &bytes(&challenge))?;
    restore_descriptor_ids(&pk_js, "allowCredentials", &allow)?;
    let credential = call_credentials("get", &js).await?;
    serialise_credential(&credential, false)
}

/// `navigator.credentials.create(options)` for registering a passkey.
pub async fn create_credential(options: &Value) -> Result<Value, PasskeyError> {
    let mut options = options.clone();
    let pk = options
        .get_mut("publicKey")
        .ok_or_else(|| PasskeyError::BadOptions("missing publicKey".into()))?;
    let challenge = take_b64(pk, "challenge")?;
    let user_id = match pk.get_mut("user") {
        Some(user) => take_b64(user, "id")?,
        None => return Err(PasskeyError::BadOptions("missing user".into())),
    };
    let exclude = take_descriptor_ids(pk, "excludeCredentials")?;
    let js = to_js(&options)?;
    let pk_js = get(&js, "publicKey")?;
    set(&pk_js, "challenge", &bytes(&challenge))?;
    set(&get(&pk_js, "user")?, "id", &bytes(&user_id))?;
    restore_descriptor_ids(&pk_js, "excludeCredentials", &exclude)?;
    let credential = call_credentials("create", &js).await?;
    serialise_credential(&credential, true)
}

// --- options: JSON -> JS ---------------------------------------------------------------------

fn take_b64(obj: &mut Value, key: &str) -> Result<Vec<u8>, PasskeyError> {
    let text = obj
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| PasskeyError::BadOptions(format!("missing {key}")))?;
    let decoded = base64url::decode(text).map_err(PasskeyError::BadOptions)?;
    if let Some(map) = obj.as_object_mut() {
        map.remove(key);
    }
    Ok(decoded)
}

fn take_descriptor_ids(pk: &mut Value, key: &str) -> Result<Vec<Vec<u8>>, PasskeyError> {
    let mut ids = Vec::new();
    if let Some(list) = pk.get_mut(key).and_then(Value::as_array_mut) {
        for descriptor in list {
            ids.push(take_b64(descriptor, "id")?);
        }
    }
    Ok(ids)
}

fn restore_descriptor_ids(pk: &JsValue, key: &str, ids: &[Vec<u8>]) -> Result<(), PasskeyError> {
    if ids.is_empty() {
        return Ok(());
    }
    let list: Array = get(pk, key)?
        .dyn_into()
        .map_err(|_| PasskeyError::BadOptions(format!("{key} is not a list")))?;
    for (i, id) in ids.iter().enumerate() {
        set(&list.get(i as u32), "id", &bytes(id))?;
    }
    Ok(())
}

fn to_js(value: &Value) -> Result<JsValue, PasskeyError> {
    JSON::parse(&value.to_string()).map_err(|e| PasskeyError::BadOptions(describe(&e)))
}

fn bytes(data: &[u8]) -> JsValue {
    Uint8Array::from(data).buffer().into()
}

fn get(obj: &JsValue, key: &str) -> Result<JsValue, PasskeyError> {
    Reflect::get(obj, &JsValue::from_str(key)).map_err(|e| PasskeyError::Browser(describe(&e)))
}

fn set(obj: &JsValue, key: &str, value: &JsValue) -> Result<(), PasskeyError> {
    Reflect::set(obj, &JsValue::from_str(key), value)
        .map(|_| ())
        .map_err(|e| PasskeyError::Browser(describe(&e)))
}

async fn call_credentials(method: &str, options: &JsValue) -> Result<JsValue, PasskeyError> {
    if !supported() {
        return Err(PasskeyError::Unsupported);
    }
    let window = web_sys::window().ok_or(PasskeyError::Unsupported)?;
    let container: JsValue = window.navigator().credentials().into();
    let function: Function = get(&container, method)?
        .dyn_into()
        .map_err(|_| PasskeyError::Unsupported)?;
    let promise: Promise = function
        .call1(&container, options)
        .map_err(|e| classify(&e))?
        .dyn_into()
        .map_err(|_| PasskeyError::Browser("credentials call returned no promise".into()))?;
    match settle(promise).await {
        Ok(v) if v.is_null() || v.is_undefined() => Err(PasskeyError::Cancelled),
        Ok(v) => Ok(v),
        Err(e) => Err(classify(&e)),
    }
}

// --- result: JS -> JSON ----------------------------------------------------------------------

fn serialise_credential(credential: &JsValue, registration: bool) -> Result<Value, PasskeyError> {
    let response = get(credential, "response")?;
    let mut resp = Map::new();
    resp.insert(
        "clientDataJSON".into(),
        b64_field(&response, "clientDataJSON")?,
    );
    if registration {
        resp.insert(
            "attestationObject".into(),
            b64_field(&response, "attestationObject")?,
        );
        // Transports help the browser pick the authenticator next time (optional).
        if let Ok(f) = get(&response, "getTransports")
            && let Ok(f) = f.dyn_into::<Function>()
            && let Ok(list) = f.call0(&response)
        {
            let list: Array = list.unchecked_into();
            let transports: Vec<Value> = list
                .iter()
                .filter_map(|t| t.as_string().map(Value::String))
                .collect();
            resp.insert("transports".into(), Value::Array(transports));
        }
    } else {
        resp.insert(
            "authenticatorData".into(),
            b64_field(&response, "authenticatorData")?,
        );
        resp.insert("signature".into(), b64_field(&response, "signature")?);
        let handle = get(&response, "userHandle")?;
        resp.insert(
            "userHandle".into(),
            if handle.is_null() || handle.is_undefined() {
                Value::Null
            } else {
                Value::String(base64url::encode(&Uint8Array::new(&handle).to_vec()))
            },
        );
    }
    let extensions = match get(credential, "getClientExtensionResults")?.dyn_into::<Function>() {
        Ok(f) => f
            .call0(credential)
            .ok()
            .and_then(|v| JSON::stringify(&v).ok())
            .and_then(|s| s.as_string())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({})),
        Err(_) => json!({}),
    };
    Ok(json!({
        "id": get(credential, "id")?.as_string().unwrap_or_default(),
        "rawId": b64_field(credential, "rawId")?,
        "type": get(credential, "type")?.as_string().unwrap_or_else(|| "public-key".into()),
        "response": Value::Object(resp),
        "extensions": extensions,
    }))
}

fn b64_field(obj: &JsValue, key: &str) -> Result<Value, PasskeyError> {
    let buffer = get(obj, key)?;
    if buffer.is_null() || buffer.is_undefined() {
        return Err(PasskeyError::Browser(format!("credential has no {key}")));
    }
    Ok(Value::String(base64url::encode(
        &Uint8Array::new(&buffer).to_vec(),
    )))
}

fn classify(error: &JsValue) -> PasskeyError {
    let name = Reflect::get(error, &JsValue::from_str("name"))
        .ok()
        .and_then(|n| n.as_string())
        .unwrap_or_default();
    match name.as_str() {
        "NotAllowedError" | "AbortError" => PasskeyError::Cancelled,
        "NotSupportedError" => PasskeyError::Unsupported,
        _ => PasskeyError::Browser(describe(error)),
    }
}

fn describe(error: &JsValue) -> String {
    let get_str = |k: &str| {
        Reflect::get(error, &JsValue::from_str(k))
            .ok()
            .and_then(|v| v.as_string())
    };
    match (get_str("name"), get_str("message")) {
        (Some(n), Some(m)) => format!("{n}: {m}"),
        _ => error.as_string().unwrap_or_else(|| format!("{error:?}")),
    }
}
