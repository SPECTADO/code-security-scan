// A small syntax highlighter for the code excerpts of a finding. It only ever produces text
// tokens (the caller renders them as React text nodes), never HTML, so repository content cannot
// inject markup. It is a tokenizer for comments, strings, numbers and keywords of the languages
// the scanner supports; it is not a parser and gets exotic syntax (template literal nesting,
// raw strings with backticks inside) only roughly right, which is fine for reading an excerpt.

export type TokenKind = "plain" | "comment" | "string" | "number" | "keyword";
export interface Token {
  kind: TokenKind;
  text: string;
}

const JS_KEYWORDS = new Set(
  "async await break case catch class const continue default delete do else enum export extends false finally for from function if import in instanceof interface let new null of private protected public readonly return static super switch this throw true try type typeof undefined var void while with yield as".split(
    " ",
  ),
);
const GO_KEYWORDS = new Set(
  "break case chan const continue default defer else fallthrough for func go goto if import interface map package range return select struct switch type var nil true false".split(
    " ",
  ),
);
const RUST_KEYWORDS = new Set(
  "as async await break const continue crate dyn else enum extern false fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while".split(
    " ",
  ),
);
const JVM_KEYWORDS = new Set(
  "as break class continue do else false for fun if import in interface is null object package return super this throw true try typealias val var when while override private public protected internal let func guard struct enum extension protocol init nil".split(
    " ",
  ),
);
const PY_KEYWORDS = new Set(
  "and as assert async await break class continue def del elif else except False finally for from global if import in is lambda None nonlocal not or pass raise return True try while with yield".split(
    " ",
  ),
);

export type Language = "js" | "go" | "rust" | "jvm" | "python" | "text";

export function languageOf(path: string | null): Language {
  const ext = (path ?? "").split(".").pop()?.toLowerCase() ?? "";
  if (["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "json"].includes(ext)) return "js";
  if (ext === "go") return "go";
  if (ext === "rs") return "rust";
  if (["kt", "kts", "swift", "java"].includes(ext)) return "jvm";
  if (ext === "py") return "python";
  return "text";
}

const KEYWORDS: Record<Language, Set<string>> = {
  js: JS_KEYWORDS,
  go: GO_KEYWORDS,
  rust: RUST_KEYWORDS,
  jvm: JVM_KEYWORDS,
  python: PY_KEYWORDS,
  text: new Set(),
};

const TOKEN_RE =
  /\/\/[^\n]*|\/\*[\s\S]*?\*\/|#[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`|\b0x[0-9a-fA-F_]+\b|\b\d[\d_]*(?:\.\d+)?\b|[A-Za-z_$][\w$]*/g;

/** Tokenises one excerpt. `#` starts a comment only in languages that use it. */
export function tokenize(code: string, language: Language): Token[] {
  if (language === "text") return [{ kind: "plain", text: code }];
  const hashComments = language === "python";
  const kw = KEYWORDS[language];
  const out: Token[] = [];
  let last = 0;
  const push = (kind: TokenKind, text: string) => {
    if (!text) return;
    const prev = out[out.length - 1];
    if (prev && prev.kind === kind && kind === "plain") prev.text += text;
    else out.push({ kind, text });
  };
  for (const m of code.matchAll(TOKEN_RE)) {
    const text = m[0];
    const at = m.index ?? 0;
    push("plain", code.slice(last, at));
    last = at + text.length;
    if (text.startsWith("//") || text.startsWith("/*")) {
      push("comment", text);
    } else if (text.startsWith("#")) {
      push(hashComments ? "comment" : "plain", text);
    } else if (text[0] === '"' || text[0] === "'" || text[0] === "`") {
      push("string", text);
    } else if (/^\d/.test(text)) {
      push("number", text);
    } else if (kw.has(text)) {
      push("keyword", text);
    } else {
      push("plain", text);
    }
  }
  push("plain", code.slice(last));
  return out;
}

/**
 * Splits tokens into lines (a multi-line comment or string is cut at the newlines, each part keeps
 * its kind) so that every rendered line can carry its own number.
 */
export function tokenLines(code: string, language: Language): Token[][] {
  const lines: Token[][] = [[]];
  for (const tok of tokenize(code, language)) {
    const parts = tok.text.split("\n");
    parts.forEach((part, i) => {
      if (i > 0) lines.push([]);
      if (part) lines[lines.length - 1]?.push({ kind: tok.kind, text: part });
    });
  }
  return lines;
}
