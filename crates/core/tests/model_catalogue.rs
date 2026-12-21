//! Validation of the model catalogue (`docs/design/stage2.md` § 30.5): the compiled-in file
//! parses and keeps every rule (version format; unique, well-formed ids; existing families; the
//! eight required families; valid tiers; allowed patterns; examples match their own entry and no
//! earlier one; prices non-negative with `as_of` within 18 months before the version; output not
//! above context; no undocumented cache prices for open-weights families) and the price rules of
//! § 33.10 (every priced entry has both prices, a date not after the version and an `https`
//! source on the vendor's own domain; cached input not above input; a priced entry's patterns
//! end in at most one `*` and no example is matched by a priced entry with other prices; no
//! pattern twice; `claude`, `gpt` and `gemini` carry prices). The rule checker is also tested
//! against broken catalogues, so a rule that silently stopped working is noticed; and a model
//! the provider prices keeps the provider's price whatever the catalogue says.

use app_core::domain::{LlmConnectorKind, PriceSource};
use app_core::llm_setup::catalogue::{
    CATALOGUE_TOML, Catalogue, REQUIRED_FAMILIES, catalogue, parse_date, price_source_ok, problems,
    version_date,
};
use app_core::llm_setup::import::{ImportInput, resolve};
use app_core::llm_setup::roles;
use app_core::repo::llm_models::Prices;
use app_core::repo::llm_setup::ProviderModel;

#[test]
fn the_catalogue_parses_and_keeps_every_rule() {
    let cat = Catalogue::parse(CATALOGUE_TOML).expect("the catalogue parses");
    let p = problems(&cat);
    assert!(p.is_empty(), "catalogue problems:\n{}", p.join("\n"));
    for f in REQUIRED_FAMILIES {
        assert!(cat.family(f).is_some(), "family {f}");
    }
    // the shared instance is the same file
    assert_eq!(catalogue(), &cat);
}

#[test]
fn every_example_resolves_to_its_own_entry() {
    let cat = catalogue();
    for m in &cat.model {
        for e in &m.examples {
            assert_eq!(cat.match_model(e).map(|x| &x.id), Some(&m.id), "{e}");
            // matching is case- and blank-insensitive
            let shouty = format!("  {}  ", e.to_uppercase());
            assert_eq!(cat.match_model(&shouty).map(|x| &x.id), Some(&m.id), "{e}");
        }
    }
    assert!(cat.match_model("no-such-model-anywhere").is_none());
    assert_eq!(
        cat.match_model("gemma3:27b").map(|m| m.id.as_str()),
        Some("gemma-3-27b")
    );
    assert_eq!(
        cat.match_model("gemma3:4b").map(|m| m.id.as_str()),
        Some("gemma")
    );
}

#[test]
fn the_role_file_parses() {
    let r = roles::parse(roles::ROLES_TOML).expect("roles parse");
    assert_eq!(r.len(), 8);
}

const BASE: &str = r#"
version = "2026-12-20"
[[family]]
id = "claude"
name = "Claude"
vendor = "Anthropic"
open_weights = false
[[family]]
id = "gpt"
name = "GPT"
vendor = "OpenAI"
open_weights = false
[[family]]
id = "gemini"
name = "Gemini"
vendor = "Google"
open_weights = false
[[family]]
id = "gemma"
name = "Gemma"
vendor = "Google"
open_weights = true
[[family]]
id = "qwen"
name = "Qwen"
vendor = "Alibaba"
open_weights = true
[[family]]
id = "deepseek"
name = "DeepSeek"
vendor = "DeepSeek"
open_weights = true
[[family]]
id = "llama"
name = "Llama"
vendor = "Meta"
open_weights = true
[[family]]
id = "mistral"
name = "Mistral"
vendor = "Mistral AI"
open_weights = false
[[model]]
id = "c"
family = "claude"
match = ["claude-*"]
examples = ["claude-x"]
tier = "strong"
[[model]]
id = "g"
family = "gpt"
match = ["gpt-*"]
examples = ["gpt-x"]
tier = "strong"
[[model]]
id = "ge"
family = "gemini"
match = ["gemini-*"]
examples = ["gemini-x"]
tier = "strong"
[[model]]
id = "gm"
family = "gemma"
match = ["gemma*"]
examples = ["gemma3"]
tier = "small"
[[model]]
id = "d"
family = "deepseek"
match = ["deepseek*"]
examples = ["deepseek-chat"]
tier = "strong"
[[model]]
id = "l"
family = "llama"
match = ["llama*"]
examples = ["llama3"]
tier = "small"
[[model]]
id = "m"
family = "mistral"
match = ["mistral*"]
examples = ["mistral"]
tier = "small"
"#;

fn problems_with(extra: &str) -> Vec<String> {
    let text = format!("{BASE}{extra}");
    let cat = Catalogue::parse(&text).expect("test catalogue parses");
    problems(&cat)
}

const QWEN: &str = "[[model]]\nid = \"q\"\nfamily = \"qwen\"\nmatch = [\"qwen*\"]\nexamples = [\"qwen3\"]\ntier = \"small\"\n";

#[test]
fn a_valid_minimal_catalogue_passes() {
    assert_eq!(problems_with(QWEN), Vec::<String>::new());
}

#[test]
fn broken_catalogues_are_reported() {
    let cases: &[(&str, &str)] = &[
        // a required family without a model
        ("", "required family \"qwen\""),
        // an unknown family
        (
            "[[model]]\nid = \"x\"\nfamily = \"nope\"\nmatch = [\"x*\"]\nexamples = [\"x\"]\ntier = \"small\"\n",
            "does not exist",
        ),
        // duplicate id
        (
            "[[model]]\nid = \"q\"\nfamily = \"qwen\"\nmatch = [\"zz*\"]\nexamples = [\"zz\"]\ntier = \"small\"\n",
            "id twice",
        ),
        // a lone star and an upper-case pattern
        (
            "[[model]]\nid = \"s\"\nfamily = \"qwen\"\nmatch = [\"*\"]\nexamples = [\"anything\"]\ntier = \"small\"\n",
            "not allowed",
        ),
        (
            "[[model]]\nid = \"u\"\nfamily = \"qwen\"\nmatch = [\"Qwen*\"]\nexamples = [\"qwen9\"]\ntier = \"small\"\n",
            "not allowed",
        ),
        // an example shadowed by an earlier entry
        (
            "[[model]]\nid = \"late\"\nfamily = \"qwen\"\nmatch = [\"claude-late*\"]\nexamples = [\"claude-late\"]\ntier = \"small\"\n",
            "earlier entry",
        ),
        // an example that does not match its entry
        (
            "[[model]]\nid = \"miss\"\nfamily = \"qwen\"\nmatch = [\"aaa*\"]\nexamples = [\"bbb\"]\ntier = \"small\"\n",
            "does not match",
        ),
        // output above context
        (
            "[[model]]\nid = \"big\"\nfamily = \"qwen\"\nmatch = [\"big*\"]\nexamples = [\"big\"]\ntier = \"small\"\ncontext_tokens = 100\nmax_output_tokens = 200\n",
            "above context",
        ),
        // a price older than 18 months
        (
            "[[model]]\nid = \"old\"\nfamily = \"qwen\"\nmatch = [\"old*\"]\nexamples = [\"old\"]\ntier = \"small\"\n[model.prices]\ninput = 1\noutput = 2\nas_of = \"2024-01-01\"\nsource = \"page\"\n",
            "18 months",
        ),
        // a negative price
        (
            "[[model]]\nid = \"neg\"\nfamily = \"qwen\"\nmatch = [\"neg*\"]\nexamples = [\"neg\"]\ntier = \"small\"\n[model.prices]\ninput = -1\noutput = 2\nas_of = \"2026-12-01\"\nsource = \"page\"\n",
            "negative price",
        ),
        // a price source that is not the vendor's own https page (§ 33.10)
        (
            "[[model]]\nid = \"src\"\nfamily = \"qwen\"\nmatch = [\"src*\"]\nexamples = [\"src\"]\ntier = \"small\"\n[model.prices]\ninput = 1\noutput = 2\nas_of = \"2026-12-01\"\nsource = \"https://openrouter.ai/qwen\"\n",
            "not an https page of the vendor",
        ),
        (
            "[[model]]\nid = \"http\"\nfamily = \"qwen\"\nmatch = [\"http*\"]\nexamples = [\"http\"]\ntier = \"small\"\n[model.prices]\ninput = 1\noutput = 2\nas_of = \"2026-12-01\"\nsource = \"http://www.alibabacloud.com/p\"\n",
            "not an https page of the vendor",
        ),
        (
            "[[model]]\nid = \"look\"\nfamily = \"qwen\"\nmatch = [\"look*\"]\nexamples = [\"look\"]\ntier = \"small\"\n[model.prices]\ninput = 1\noutput = 2\nas_of = \"2026-12-01\"\nsource = \"https://alibabacloud.com.evil.example/p\"\n",
            "not an https page of the vendor",
        ),
        // a price dated after the catalogue version
        (
            "[[model]]\nid = \"late-price\"\nfamily = \"qwen\"\nmatch = [\"lp*\"]\nexamples = [\"lp\"]\ntier = \"small\"\n[model.prices]\ninput = 1\noutput = 2\nas_of = \"2026-12-21\"\nsource = \"https://www.alibabacloud.com/p\"\n",
            "18 months",
        ),
        // a cached-input price above the input price
        (
            "[[model]]\nid = \"cr\"\nfamily = \"claude\"\nmatch = [\"cr\"]\nexamples = [\"cr\"]\ntier = \"small\"\n[model.prices]\ninput = 1\noutput = 2\ncache_read = 5\nas_of = \"2026-12-01\"\nsource = \"https://www.anthropic.com/pricing\"\n",
            "cache_read above input",
        ),
        // a priced pattern with a `*` inside: one price would cover different models
        (
            "[[model]]\nid = \"inner\"\nfamily = \"claude\"\nmatch = [\"in*ner\"]\nexamples = [\"inxner\"]\ntier = \"small\"\n[model.prices]\ninput = 1\noutput = 2\nas_of = \"2026-12-01\"\nsource = \"https://www.anthropic.com/pricing\"\n",
            "before its end",
        ),
        // two priced entries with different prices that both match one example
        (
            "[[model]]\nid = \"p-a\"\nfamily = \"claude\"\nmatch = [\"pa-1\"]\nexamples = [\"pa-1\"]\ntier = \"small\"\n[model.prices]\ninput = 1\noutput = 2\nas_of = \"2026-12-01\"\nsource = \"https://www.anthropic.com/pricing\"\n[[model]]\nid = \"p-b\"\nfamily = \"claude\"\nmatch = [\"pa-*\"]\nexamples = [\"pa-2\"]\ntier = \"small\"\n[model.prices]\ninput = 3\noutput = 4\nas_of = \"2026-12-01\"\nsource = \"https://www.anthropic.com/pricing\"\n",
            "with other prices",
        ),
        // the same pattern in two entries
        (
            "[[model]]\nid = \"dup\"\nfamily = \"qwen\"\nmatch = [\"qwen*\"]\nexamples = [\"zzq\"]\ntier = \"small\"\n",
            "appears twice",
        ),
        // undocumented cache prices for an open-weights family
        (
            "[[model]]\nid = \"cache\"\nfamily = \"qwen\"\nmatch = [\"cache*\"]\nexamples = [\"cache\"]\ntier = \"small\"\n[model.prices]\ninput = 1\noutput = 2\ncache_read = 1\nas_of = \"2026-12-01\"\nsource = \"page\"\n",
            "cache_documented",
        ),
    ];
    for (extra, want) in cases {
        let extra = if want.contains("required family") {
            (*extra).to_owned()
        } else {
            format!("{QWEN}{extra}")
        };
        let p = problems_with(&extra);
        assert!(
            p.iter().any(|x| x.contains(want)),
            "expected a problem containing {want:?}, got {p:?}"
        );
    }
}

#[test]
fn format_errors_are_refused() {
    // an invalid version, a price without as_of, an unknown tier, an unknown key
    assert!(
        !problems(&Catalogue::parse(&BASE.replace("2026-12-20", "20261220")).unwrap()).is_empty()
    );
    for bad in [
        format!("{BASE}{QWEN}[model.prices]\ninput = 1\noutput = 2\nsource = \"p\"\n"),
        format!(
            "{BASE}[[model]]\nid = \"t\"\nfamily = \"qwen\"\nmatch = [\"t*\"]\nexamples = [\"t\"]\ntier = \"giant\"\n"
        ),
        format!("{BASE}{QWEN}colour = \"red\"\n"),
    ] {
        assert!(Catalogue::parse(&bad).is_err(), "{bad}");
    }
}

#[test]
fn every_priced_entry_has_a_date_and_a_vendor_source() {
    let cat = catalogue();
    let version = version_date(&cat.version).unwrap();
    let mut priced = 0;
    for m in &cat.model {
        let Some(p) = &m.prices else { continue };
        priced += 1;
        assert!(p.input >= 0 && p.output >= 0, "{}", m.id);
        let d = parse_date(&p.as_of).unwrap_or_else(|| panic!("{}: as_of", m.id));
        assert!(d <= version, "{}: as_of after the version", m.id);
        assert!(
            price_source_ok(&m.family, &p.source),
            "{}: source {}",
            m.id,
            p.source
        );
        if let Some(c) = p.cache_read {
            assert!(c <= p.input, "{}", m.id);
        }
    }
    assert!(priced > 0);
    // At least the three closed families with vendor API prices carry prices (§ 33.10).
    for fam in ["claude", "gpt", "gemini"] {
        assert!(
            cat.model
                .iter()
                .any(|m| m.family == fam && m.prices.is_some()),
            "family {fam} has no priced entry"
        );
    }
    // Open-weights families without a vendor API price stay unpriced.
    for fam in ["llama", "gemma"] {
        assert!(
            cat.model
                .iter()
                .all(|m| m.family != fam || m.prices.is_none()),
            "family {fam} is priced"
        );
    }
}

#[test]
fn price_sources_are_checked_by_host() {
    assert!(price_source_ok(
        "claude",
        "https://platform.claude.com/docs/en/about-claude/pricing"
    ));
    assert!(price_source_ok("gpt", "https://openai.com/api/pricing/"));
    assert!(!price_source_ok("gpt", "https://openai.com.example.net/x"));
    assert!(!price_source_ok("gpt", "https://user@openai.com/x"));
    assert!(!price_source_ok("gpt", "http://openai.com/x"));
    assert!(!price_source_ok("claude", "https://openai.com/pricing"));
    assert!(!price_source_ok("unknown", "https://openai.com/pricing"));
}

fn provider_model(name: &str, prices: Prices) -> ProviderModel {
    ProviderModel {
        model_name: name.into(),
        prices,
        extra: serde_json::json!({}),
        ..Default::default()
    }
}

#[test]
fn a_provider_price_is_never_overridden_by_the_catalogue() {
    let cat = catalogue();
    let provider = Prices {
        input: Some(7),
        output: Some(11),
        cache_read: None,
        cache_write: None,
    };
    let mut checked = 0;
    for m in cat.model.iter().filter(|m| m.prices.is_some()) {
        let cp = m.prices.as_ref().unwrap();
        for e in &m.examples {
            for kind in [LlmConnectorKind::OpenaiCompat, LlmConnectorKind::Anthropic] {
                // The provider prices the model: its price wins, the catalogue's is not used.
                let p = provider_model(e, provider);
                let r = resolve(
                    ImportInput {
                        connector_id: uuid::Uuid::nil(),
                        kind,
                        provider: &p,
                        enabled: true,
                        self_hosted_zero_price: false,
                    },
                    cat,
                );
                assert_eq!(r.model.prices, provider, "{e}");
                assert_eq!(r.facts.price_source, PriceSource::Openrouter, "{e}");
                assert_eq!(r.facts.price_as_of, None, "{e}");
                // Without a provider price the catalogue's dated price fills in.
                let p = provider_model(e, Prices::default());
                let r = resolve(
                    ImportInput {
                        connector_id: uuid::Uuid::nil(),
                        kind,
                        provider: &p,
                        enabled: true,
                        self_hosted_zero_price: false,
                    },
                    cat,
                );
                assert_eq!(r.model.prices.input, Some(cp.input), "{e}");
                assert_eq!(r.model.prices.output, Some(cp.output), "{e}");
                assert_eq!(r.facts.price_source, PriceSource::Catalogue, "{e}");
                assert_eq!(r.facts.price_as_of, parse_date(&cp.as_of), "{e}");
                checked += 1;
            }
        }
    }
    assert!(checked > 0);
}

/// A dated snapshot the vendor prices higher than its alias never takes the alias's price: a
/// catalogue price below the real one would let a scan pass its cost ceiling (§ 33.10).
#[test]
fn snapshots_with_a_higher_vendor_price_are_not_priced_as_the_alias() {
    let cat = catalogue();
    // OpenAI prices gpt-4o-2024-05-13 at 5 / 15 USD per million tokens, the alias at 2.50 / 10.
    let name = "gpt-4o-2024-05-13";
    let priced = cat
        .match_model(name)
        .and_then(|m| m.prices.as_ref())
        .map(|p| p.input);
    assert!(
        priced.is_none_or(|input| input >= 5_000_000),
        "{name} would be priced at {priced:?} micro-USD per million input tokens"
    );
}
