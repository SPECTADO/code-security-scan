//! Language detection and file flags (docs/design/stage2.md § 8.1).

use crate::FileFlag;
use crate::fsutil::file_name;
use crate::model::Lang;
use crate::rules::rules;

/// Language of a path: the parser to use and the language name written to the index.
pub(crate) fn language(path: &str) -> (Lang, &'static str) {
    let name = file_name(path);
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
        return (Lang::TypeScript, "typescript");
    }
    let ext = match lower.rfind('.') {
        Some(i) if i > 0 => &lower[i + 1..],
        _ => "",
    };
    let full = match ext {
        "ts" | "mts" | "cts" => Some((Lang::TypeScript, "typescript")),
        "tsx" => Some((Lang::Tsx, "typescript")),
        "js" | "mjs" | "cjs" | "jsx" => Some((Lang::JavaScript, "javascript")),
        "go" => Some((Lang::Go, "go")),
        "rs" => Some((Lang::Rust, "rust")),
        "swift" => Some((Lang::Swift, "swift")),
        "kt" | "kts" => Some((Lang::Kotlin, "kotlin")),
        _ => None,
    };
    if let Some(f) = full {
        return f;
    }
    let text = match ext {
        "py" | "pyi" | "pyw" => "python",
        "java" => "java",
        "rb" | "rake" | "gemspec" => "ruby",
        "php" | "phtml" => "php",
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "ino" => "cpp",
        "m" | "mm" => "objective-c",
        "cs" | "cshtml" | "razor" => "csharp",
        "fs" | "fsx" => "fsharp",
        "scala" | "sc" => "scala",
        "groovy" | "gradle" => "groovy",
        "dart" => "dart",
        "lua" => "lua",
        "pl" | "pm" => "perl",
        "r" => "r",
        "ex" | "exs" | "heex" => "elixir",
        "erl" | "hrl" => "erlang",
        "hs" => "haskell",
        "clj" | "cljs" | "cljc" | "edn" => "clojure",
        "zig" => "zig",
        "nim" => "nim",
        "sol" => "solidity",
        "sh" | "bash" | "zsh" | "ksh" | "fish" => "shell",
        "ps1" | "psm1" => "powershell",
        "bat" | "cmd" => "batch",
        "sql" => "sql",
        "html" | "htm" | "xhtml" => "html",
        "css" | "scss" | "sass" | "less" | "styl" => "css",
        "vue" => "vue",
        "svelte" => "svelte",
        "astro" => "astro",
        "ejs" | "hbs" | "handlebars" | "pug" | "jade" | "njk" | "mustache" | "liquid" | "twig"
        | "erb" | "tmpl" | "gotmpl" => "template",
        "yaml" | "yml" => "yaml",
        "json" | "jsonc" | "json5" => "json",
        "toml" => "toml",
        "xml" | "xsd" | "xsl" | "plist" => "xml",
        "ini" | "cfg" | "conf" | "properties" => "ini",
        "md" | "mdx" | "markdown" | "rst" | "adoc" => "markdown",
        "tf" | "tfvars" | "hcl" => "hcl",
        "proto" => "protobuf",
        "graphql" | "gql" => "graphql",
        "txt" => "text",
        _ => "",
    };
    if !text.is_empty() {
        return (Lang::Text, text);
    }
    let by_name = match name {
        "Dockerfile" | "Containerfile" => "dockerfile",
        "Makefile" | "GNUmakefile" | "makefile" => "makefile",
        "Jenkinsfile" => "groovy",
        "Gemfile" | "Rakefile" => "ruby",
        _ if name.starts_with("Dockerfile.") => "dockerfile",
        _ if name.starts_with(".env") => "dotenv",
        _ => "text",
    };
    (Lang::Text, by_name)
}

fn components(path: &str) -> impl Iterator<Item = &str> {
    let dir = match path.rfind('/') {
        Some(i) => &path[..i],
        None => "",
    };
    dir.split('/').filter(|s| !s.is_empty())
}

/// Flags decided from the path alone (`minified` and content markers come later).
pub(crate) fn path_flags(path: &str) -> Vec<FileFlag> {
    let c = &rules().classification;
    let name = file_name(path);
    let mut flags = Vec::new();
    if components(path).any(|d| c.vendored_dirs.iter().any(|v| v == d)) {
        flags.push(FileFlag::Vendored);
    }
    let is_test = c.test_suffixes.iter().any(|s| name.ends_with(s.as_str()))
        || (c.test_prefixes.iter().any(|p| name.starts_with(p.as_str())) && name.ends_with(".py"))
        || components(path).any(|d| c.test_dirs.iter().any(|t| t == d));
    if is_test {
        flags.push(FileFlag::Test);
    }
    let lower = name.to_ascii_lowercase();
    if c.generated_suffixes
        .iter()
        .any(|s| lower.ends_with(&s.to_ascii_lowercase()))
        || c.generated_prefixes
            .iter()
            .any(|p| name.starts_with(p.as_str()))
    {
        flags.push(FileFlag::Generated);
    }
    let is_config = c.config_names.iter().any(|n| n == name)
        || c.config_prefixes
            .iter()
            .any(|p| name.starts_with(p.as_str()))
        || c.config_suffixes
            .iter()
            .any(|s| lower.ends_with(s.as_str()))
        || c.config_dirs.iter().any(|d| {
            let d = d.as_str();
            path.starts_with(&format!("{d}/")) || path.contains(&format!("/{d}/"))
        });
    if is_config {
        flags.push(FileFlag::Config);
    }
    flags
}

/// Flags decided from the first bytes of the content.
pub(crate) fn content_flags(path: &str, head: &[u8], flags: &mut Vec<FileFlag>) {
    let c = &rules().classification;
    let head2k = String::from_utf8_lossy(&head[..head.len().min(2048)]);
    if !flags.contains(&FileFlag::Generated)
        && c.generated_markers
            .iter()
            .any(|group| group.iter().all(|m| head2k.contains(m.as_str())))
    {
        flags.push(FileFlag::Generated);
    }
    let lower = path.to_ascii_lowercase();
    if !flags.contains(&FileFlag::Config) && (lower.ends_with(".yaml") || lower.ends_with(".yml")) {
        let head4k = String::from_utf8_lossy(&head[..head.len().min(4096)]);
        if c.kubernetes_markers
            .iter()
            .all(|m| head4k.contains(m.as_str()))
        {
            flags.push(FileFlag::Config);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages_and_tiers() {
        assert_eq!(language("src/a.ts").0, Lang::TypeScript);
        assert_eq!(language("src/a.tsx"), (Lang::Tsx, "typescript"));
        assert_eq!(language("a.jsx"), (Lang::JavaScript, "javascript"));
        assert_eq!(language("types/x.d.ts").0, Lang::TypeScript);
        assert_eq!(language("cmd/main.go").0, Lang::Go);
        assert_eq!(language("Sources/App/x.swift").0, Lang::Swift);
        assert_eq!(language("x.kts").0, Lang::Kotlin);
        assert_eq!(language("app.py"), (Lang::Text, "python"));
        assert_eq!(language("Dockerfile"), (Lang::Text, "dockerfile"));
        assert_eq!(language("LICENSE"), (Lang::Text, "text"));
    }

    #[test]
    fn flags_from_paths_and_headers() {
        assert_eq!(path_flags("vendor/x/y.go"), vec![FileFlag::Vendored]);
        assert_eq!(
            path_flags("a/node_modules/b/i.js"),
            vec![FileFlag::Vendored]
        );
        assert_eq!(path_flags("pkg/a_test.go"), vec![FileFlag::Test]);
        assert_eq!(path_flags("src/__tests__/a.ts"), vec![FileFlag::Test]);
        assert_eq!(path_flags("api/x.pb.go"), vec![FileFlag::Generated]);
        assert_eq!(path_flags("public/app.min.js"), vec![FileFlag::Generated]);
        assert_eq!(path_flags("Dockerfile"), vec![FileFlag::Config]);
        assert_eq!(
            path_flags(".github/workflows/ci.yml"),
            vec![FileFlag::Config]
        );
        assert!(path_flags("src/app.ts").is_empty());
        let mut f = Vec::new();
        content_flags(
            "x.go",
            b"// Code generated by protoc-gen-go. DO NOT EDIT.\npackage x",
            &mut f,
        );
        assert_eq!(f, vec![FileFlag::Generated]);
        let mut f = Vec::new();
        content_flags("k/app.yaml", b"apiVersion: v1\nkind: Service\n", &mut f);
        assert_eq!(f, vec![FileFlag::Config]);
    }
}
