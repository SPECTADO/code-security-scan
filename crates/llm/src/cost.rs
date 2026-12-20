//! Cost arithmetic (§ 4.6, § 4.7): integer micro-USD, prices per million tokens, rounded up.

use api_types::scans::CostSource;
use app_core::domain::Micros;
use app_core::repo::llm_models::Prices;
use serde_json::Value;

use crate::{ChatRequest, Cost, Usage};

const MILLION: u128 = 1_000_000;

/// `tokens x price / 1e6`, rounded up, saturating at `i64::MAX`.
fn per_million(tokens: u64, price: Micros) -> i64 {
    let price = u128::try_from(price.max(0)).unwrap_or(0);
    let v = (u128::from(tokens) * price).div_ceil(MILLION);
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Whether every price needed to compute a cost is known (a model with an unknown price is
/// unusable while a cost ceiling applies, § 4.6).
pub fn is_priced(p: &Prices) -> bool {
    p.input.is_some() && p.output.is_some()
}

/// Cost of one call. The provider's own figure wins (`provider`); otherwise the prices
/// (`computed`; a missing cache price falls back to the input price); an unpriced model costs
/// 0 (`unpriced`).
pub fn call_cost(prices: &Prices, usage: &Usage) -> Cost {
    if let Some(p) = usage.provider_cost_micros {
        return Cost {
            micros: p.max(0),
            source: CostSource::Provider,
        };
    }
    if !is_priced(prices) {
        return Cost {
            micros: 0,
            source: CostSource::Unpriced,
        };
    }
    let input = prices.input.unwrap_or(0);
    let output = prices.output.unwrap_or(0);
    let micros = per_million(usage.input_tokens, input)
        .saturating_add(per_million(usage.output_tokens, output))
        .saturating_add(per_million(
            usage.cache_read_tokens,
            prices.cache_read.unwrap_or(input),
        ))
        .saturating_add(per_million(
            usage.cache_write_tokens,
            prices.cache_write.unwrap_or(input),
        ));
    Cost {
        micros,
        source: CostSource::Computed,
    }
}

/// Deliberate over-estimate of a request's input tokens: UTF-8 bytes / 3, rounded up (§ 4.7).
pub fn estimate_input_tokens(req: &ChatRequest) -> u64 {
    let mut bytes = req.system.len();
    for m in &req.messages {
        bytes += serde_json::to_string(&m.content).map_or(0, |s| s.len());
    }
    for t in &req.tools {
        bytes += t.name.len() + t.description.len() + t.input_schema.to_string().len();
    }
    if let Some(s) = &req.output_schema {
        bytes += s.to_string().len();
    }
    (bytes as u64).div_ceil(3)
}

/// The worst case reserved before a call: estimated input at the dearer of the input and
/// cache-write prices plus the full output cap at the output price. Returns `(micros, tokens)`.
pub fn reservation(prices: &Prices, input_tokens: u64, max_output_tokens: u64) -> (i64, i64) {
    let input_price = prices
        .input
        .unwrap_or(0)
        .max(prices.cache_write.unwrap_or(0));
    let micros = per_million(input_tokens, input_price)
        .saturating_add(per_million(max_output_tokens, prices.output.unwrap_or(0)));
    let tokens = i64::try_from(input_tokens.saturating_add(max_output_tokens)).unwrap_or(i64::MAX);
    (micros, tokens)
}

/// Parses a non-negative decimal (`"0.00003"`, `"1.5e-7"`, `"12"`) multiplied by `10^scale`,
/// rounded up, without floating point. `None` for negative, malformed or too large values.
pub fn parse_decimal_scaled(s: &str, scale: u32) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    let (mantissa, exp) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], s[i + 1..].parse::<i32>().ok()?),
        None => (s, 0),
    };
    let (int, frac) = match mantissa.split_once('.') {
        Some((a, b)) => (a, b),
        None => (mantissa, ""),
    };
    if (int.is_empty() && frac.is_empty())
        || !int.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let digits = format!("{int}{frac}");
    let digits = digits.trim_start_matches('0');
    // value = digits * 10^(exp - frac.len()); scaled = digits * 10^(exp - frac.len() + scale)
    let shift = i64::from(exp) - frac.len() as i64 + i64::from(scale);
    if digits.is_empty() {
        return Some(0);
    }
    if shift >= 0 {
        if digits.len() as i64 + shift > 18 {
            return None;
        }
        let base: i64 = digits.parse().ok()?;
        base.checked_mul(10i64.checked_pow(u32::try_from(shift).ok()?)?)
    } else {
        let cut = usize::try_from(-shift).ok()?;
        if cut >= digits.len() {
            // the whole value is below one unit: rounds up to 1
            return Some(1);
        }
        let (keep, rest) = digits.split_at(digits.len() - cut);
        if keep.len() > 18 {
            return None;
        }
        let mut v: i64 = keep.parse().ok()?;
        if rest.bytes().any(|b| b != b'0') {
            v = v.checked_add(1)?;
        }
        Some(v)
    }
}

/// A JSON number or numeric string scaled like [`parse_decimal_scaled`].
pub fn json_decimal_scaled(v: &Value, scale: u32) -> Option<i64> {
    match v {
        Value::Number(n) => parse_decimal_scaled(&n.to_string(), scale),
        Value::String(s) => parse_decimal_scaled(s, scale),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals() {
        assert_eq!(parse_decimal_scaled("0.00003", 12), Some(30_000_000));
        assert_eq!(parse_decimal_scaled("0.0000025", 12), Some(2_500_000));
        assert_eq!(parse_decimal_scaled("1.5e-7", 12), Some(150_000));
        assert_eq!(parse_decimal_scaled("2E-6", 12), Some(2_000_000));
        assert_eq!(parse_decimal_scaled("0", 12), Some(0));
        assert_eq!(parse_decimal_scaled("12", 6), Some(12_000_000));
        assert_eq!(parse_decimal_scaled("0.0000001", 6), Some(1)); // rounds up
        assert_eq!(parse_decimal_scaled("0.0012345", 6), Some(1235));
        assert_eq!(parse_decimal_scaled("-1", 12), None);
        assert_eq!(parse_decimal_scaled("abc", 12), None);
        assert_eq!(parse_decimal_scaled(".", 12), None);
        assert_eq!(parse_decimal_scaled("1e30", 12), None);
    }

    #[test]
    fn cost_rounds_up_and_prefers_provider() {
        let p = Prices {
            input: Some(3_000_000),
            output: Some(15_000_000),
            cache_read: Some(300_000),
            cache_write: None,
        };
        let u = Usage {
            input_tokens: 1,
            output_tokens: 1,
            cache_read_tokens: 10,
            cache_write_tokens: 1,
            provider_cost_micros: None,
        };
        // 3 + 15 + ceil(3.0) + 3 (cache write at the input price)
        assert_eq!(
            call_cost(&p, &u),
            Cost {
                micros: 24,
                source: CostSource::Computed
            }
        );
        let u2 = Usage {
            provider_cost_micros: Some(7),
            ..u
        };
        assert_eq!(
            call_cost(&p, &u2),
            Cost {
                micros: 7,
                source: CostSource::Provider
            }
        );
        assert_eq!(
            call_cost(&Prices::default(), &u),
            Cost {
                micros: 0,
                source: CostSource::Unpriced
            }
        );
        let one = Usage {
            input_tokens: 1,
            ..Usage::default()
        };
        let cheap = Prices {
            input: Some(1),
            output: Some(1),
            ..Prices::default()
        };
        assert_eq!(
            call_cost(&cheap, &one).micros,
            1,
            "fractions of a micro-dollar round up"
        );
    }

    #[test]
    fn reservation_is_the_worst_case() {
        let p = Prices {
            input: Some(3_000_000),
            output: Some(15_000_000),
            cache_read: None,
            cache_write: Some(3_750_000),
        };
        assert_eq!(
            reservation(&p, 1_000_000, 1_000_000),
            (18_750_000, 2_000_000)
        );
    }
}
