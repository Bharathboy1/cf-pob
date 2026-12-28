use crate::dom::RealmId;
use crate::host;
use std::cell::RefCell;
use std::collections::HashMap;

#[allow(dead_code)]
pub struct MessageRecord {
  pub from: RealmId,
  pub to: RealmId,
  pub event: String,
  pub token: Option<String>,
  pub at: f64,
}

thread_local! {
  pub static MESSAGES: RefCell<Vec<MessageRecord>> = const { RefCell::new(Vec::new()) };
  static FORCED: RefCell<HashMap<String, Vec<u8>>> = RefCell::new(HashMap::new());
  pub static KEYS: RefCell<Vec<(String, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
  pub static COOKIES: RefCell<Vec<(RealmId, String, String)>> = const { RefCell::new(Vec::new()) };
}

pub fn message<'s>(scope: &mut v8::PinScope<'s, '_>, from: RealmId, to: RealmId, data: &v8::Global<v8::Value>) {
  let local = v8::Local::new(scope, data);
  let object = local.to_object(scope).filter(|_| local.is_object());
  let mut text = |name: &str| object.and_then(|object| crate::impls::util::get_prop(scope, object, name)).filter(|value| value.is_string()).map(|value| value.to_rust_string_lossy(scope));
  let event = text("event").unwrap_or_default();
  let token = text("token").filter(|token| !token.is_empty());
  if std::env::var("CF_TRACE_MESSAGES").is_ok() {
    if let Some(object) = object {
      let mut fields = Vec::new();
      for name in ["sToken", "chlId", "token", "sitekey", "chlPageData", "siteurl"] {
        if let Some(value) = crate::impls::util::get_prop(scope, object, name) {
          let kind = if value.is_undefined() { "undefined".to_string() } else if value.is_null() { "null".to_string() } else if value.is_string() { format!("str({})", value.to_rust_string_lossy(scope).len()) } else { format!("other({})", value.to_rust_string_lossy(scope)) };
          fields.push(format!("{name}={kind}"));
        }
      }
      host::log(format!("message fields from {from}->{to} event={event}: {}", fields.join(" ")));
    }
  }
  let at = host::with(|host| host.started.elapsed().as_secs_f64() * 1000.0);
  MESSAGES.with(|messages| messages.borrow_mut().push(MessageRecord { from, to, event, token, at }));
}

pub fn has_message(event: &str) -> bool {
  MESSAGES.with(|messages| messages.borrow().iter().any(|message| message.event == event))
}

pub fn since_first(event: &str) -> Option<f64> {
  let now = host::with(|host| host.started.elapsed().as_secs_f64() * 1000.0);
  MESSAGES.with(|messages| messages.borrow().iter().find(|message| message.event == event).map(|message| now - message.at))
}

pub fn turnstile_token() -> Option<String> {
  MESSAGES.with(|messages| messages.borrow().iter().rev().find(|message| message.event == "complete").and_then(|message| message.token.clone()))
}

pub fn forced_key(label: &str) -> Option<Vec<u8>> {
  FORCED.with(|forced| forced.borrow().get(label).cloned())
}

pub fn session_key(label: &str, bytes: &[u8]) {
  KEYS.with(|keys| keys.borrow_mut().push((label.to_string(), bytes.to_vec())));
}

pub fn cookie_set(realm: RealmId, name: &str, value: &str) {
  COOKIES.with(|cookies| cookies.borrow_mut().push((realm, name.to_string(), value.to_string())));
}

#[derive(Clone, Debug)]
pub struct PreclearanceCapture {
  pub secondary_token: String,
  pub clearance_url: String,
}

static PRECLEARANCE: std::sync::Mutex<Option<PreclearanceCapture>> = std::sync::Mutex::new(None);

pub fn capture_preclearance(url: &str, body: &Option<Vec<u8>>) -> bool {
  if !url.contains("/cdn-cgi/challenge-platform/") || !url.contains("/c/") {
    return false;
  }
  let Some(bytes) = body else { return false; };
  let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else { return false; };
  let Some(secondary) = value.get("secondaryToken").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else { return false; };
  if let Ok(expected) = std::env::var("CF_PRECLEARANCE_SITEKEY") {
    if !expected.is_empty() {
      let actual = value.get("sitekey").and_then(|v| v.as_str()).unwrap_or("");
      if actual != expected {
        return false;
      }
    }
  }
  let short: String = url.chars().take(80).collect();
  host::log(format!("preclearance captured: {} chars, url={}", secondary.len(), short));
  if let Ok(mut slot) = PRECLEARANCE.lock() {
    *slot = Some(PreclearanceCapture {
      secondary_token: secondary.to_string(),
      clearance_url: url.to_string(),
    });
  }
  true
}

pub fn preclearance() -> Option<PreclearanceCapture> {
  PRECLEARANCE.lock().ok().and_then(|slot| slot.clone())
}
