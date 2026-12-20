//! Per-file summaries produced by the language extractors and consumed by the cross-file
//! resolution in `graph.rs`. Nothing here is written to the output directly.

use std::collections::{BTreeMap, HashMap};

use crate::{EntryPointKind, MarkerKind, ParseStatus, Tier, UnitKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Lang {
    TypeScript,
    Tsx,
    JavaScript,
    Go,
    Rust,
    Swift,
    Kotlin,
    /// Text tier; the language name is kept on the file entry.
    Text,
}

impl Lang {
    pub(crate) fn tier(self) -> Tier {
        match self {
            Lang::TypeScript | Lang::Tsx | Lang::JavaScript | Lang::Go => Tier::Full,
            Lang::Rust | Lang::Swift | Lang::Kotlin => Tier::Basic,
            Lang::Text => Tier::Text,
        }
    }

    pub(crate) fn is_ts_family(self) -> bool {
        matches!(self, Lang::TypeScript | Lang::Tsx | Lang::JavaScript)
    }
}

/// A type as written: `T`, `pkg.T` (Go) or `ns.T` (TypeScript namespace import).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct TypeRef {
    pub qual: Option<String>,
    pub name: String,
}

impl TypeRef {
    pub(crate) fn plain(name: impl Into<String>) -> Self {
        TypeRef {
            qual: None,
            name: name.into(),
        }
    }
}

/// The receiver of a member call `recv.name()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Recv {
    This,
    Super,
    /// A bare identifier: local variable, parameter, import binding or package alias.
    Var(String),
    /// `this.field`.
    ThisField(String),
    /// `var.field` (Go `s.db`, TS `svc.repo`).
    Field(String, String),
    /// `new X()` (TS) or a composite literal `T{}` / `&T{}` (Go).
    Type(TypeRef),
    /// A longer chain (`r.URL.Query().Get`) whose root identifier is known.
    Chain(String),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Callee {
    Name(String),
    Member {
        recv: Recv,
        name: String,
    },
    /// `new X()`: the constructor of X.
    New(TypeRef),
    /// `super(...)`.
    SuperCtor,
}

impl Callee {
    pub(crate) fn short_name(&self) -> Option<&str> {
        match self {
            Callee::Name(n) => Some(n),
            Callee::Member { name, .. } => Some(name),
            Callee::New(t) => Some(&t.name),
            Callee::SuperCtor => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CallSite {
    pub unit: usize,
    pub callee: Callee,
    /// A function passed as a value (`arr.map(fn)`, `mux.HandleFunc(p, h)`): only resolved
    /// targets produce an edge, never `name_only`.
    pub is_ref: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct UnitDraft {
    pub kind: UnitKind,
    pub name: String,
    pub qualified_name: String,
    pub start_line: u32,
    pub end_line: u32,
    pub start_byte: u64,
    pub end_byte: u64,
    pub body_hash: String,
    pub exported: bool,
    /// Enclosing unit (never the module unit).
    pub parent: Option<usize>,
    /// Name under which the unit is visible in its parent scope.
    pub local_name: Option<String>,
    /// Class, struct or receiver type of a method.
    pub owner: Option<String>,
    /// Variables and parameters whose type is known (name -> type).
    pub vars: HashMap<String, TypeRef>,
}

/// How an entry point names its handler; resolved after all files are summarised.
#[derive(Debug, Clone)]
pub(crate) enum HandlerRef {
    Unit(usize),
    /// A function reference (`handler`, `ctrl.list`, `pkg.Handler`) seen in `unit`.
    Callee {
        unit: usize,
        callee: Callee,
    },
    /// `ServeHTTP` of the type of the expression (Go `http.Handler` values).
    ServeHttp {
        unit: usize,
        ty: TyExpr,
    },
    /// Every exported method of the type (Go gRPC `RegisterXServer(s, impl)`).
    MethodsOf {
        unit: usize,
        ty: TyExpr,
    },
    /// Every function of an object literal (GraphQL resolver maps), route = key path.
    ObjectFns {
        unit: usize,
        obj: ObjRef,
    },
    /// The default export of this file (Next.js `pages/api`).
    DefaultExport,
    /// The file's module unit.
    Module,
}

#[derive(Debug, Clone)]
pub(crate) enum TyExpr {
    Type(TypeRef),
    /// The (first) result type of a called function.
    CallResult(Callee),
    Var(String),
}

#[derive(Debug, Clone)]
pub(crate) enum ObjRef {
    /// An identifier: a local or imported variable bound to an object literal.
    Name(String),
    /// An inline object literal registered under this synthetic key.
    Inline(String),
}

#[derive(Debug, Clone)]
pub(crate) struct EntryCand {
    pub kind: EntryPointKind,
    pub framework: Option<String>,
    pub http_method: Option<String>,
    pub route: Option<String>,
    pub rule_id: String,
    pub target: HandlerRef,
}

#[derive(Debug, Clone)]
pub(crate) struct SinkDraft {
    pub unit: usize,
    pub line: u32,
    pub kind: String,
    pub callee: Option<String>,
    pub rule_id: String,
}

#[derive(Debug, Clone)]
pub(crate) struct MarkerDraft {
    pub line: u32,
    pub kind: MarkerKind,
    pub rule_id: String,
    pub detail: Option<String>,
    /// `None`: the innermost unit containing the line is chosen when emitting.
    pub unit: Option<usize>,
}

// ---------------------------------------------------------------------------------------------
// TypeScript / JavaScript

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ImportKind {
    Named(String),
    Default,
    Namespace,
    /// `const x = require('m')`: the whole module object.
    CjsWhole,
}

#[derive(Debug, Clone)]
pub(crate) struct ImportBinding {
    pub spec: String,
    pub kind: ImportKind,
}

#[derive(Debug, Clone)]
pub(crate) enum ExportTarget {
    Local(String),
    Reexport {
        spec: String,
        name: String,
    },
    Unit(usize),
    /// `export default wrap(handler)`: the reference inside the wrapper.
    Callee(Callee),
}

#[derive(Debug, Clone)]
pub(crate) enum ObjMember {
    Unit(usize),
    /// `{ user }` or `{ user: users.get }`: a reference resolved like a call target.
    Ref(Callee),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClassKind {
    Class,
    Abstract,
    Interface,
}

#[derive(Debug, Clone)]
pub(crate) struct ClassInfo {
    pub kind: ClassKind,
    pub methods: BTreeMap<String, usize>,
    pub abstract_methods: Vec<String>,
    pub extends: Vec<TypeRef>,
    pub implements: Vec<TypeRef>,
    pub fields: HashMap<String, TypeRef>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TsInfo {
    /// (parent unit, local name) -> unit. `None` parent = module scope.
    pub scope: HashMap<(Option<usize>, String), usize>,
    pub classes: HashMap<String, ClassInfo>,
    /// Variable name (or inline key) -> (key path, member) of the functions of its object
    /// literal.
    pub objects: HashMap<String, Vec<(String, ObjMember)>>,
    pub top_vars: HashMap<String, TypeRef>,
    pub imports: HashMap<String, ImportBinding>,
    /// Every module specifier this file refers to (imports, re-exports, `require`, `import()`).
    pub specs: Vec<String>,
    pub exports: HashMap<String, ExportTarget>,
    pub star_exports: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Go

#[derive(Debug, Clone)]
pub(crate) enum GoType {
    Struct {
        fields: HashMap<String, TypeRef>,
        embedded: Vec<TypeRef>,
    },
    Interface {
        methods: Vec<String>,
        embedded: Vec<TypeRef>,
    },
    /// Any other named type (`type X Y`): no methods are inherited.
    Other,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct GoInfo {
    pub package: String,
    /// alias (explicit or `None`) and import path.
    pub imports: Vec<(Option<String>, String)>,
    pub types: HashMap<String, GoType>,
    pub func_results: HashMap<String, TypeRef>,
    pub vars: HashMap<String, TypeRef>,
    pub funcs: HashMap<String, usize>,
    /// (receiver type, method) -> unit.
    pub methods: HashMap<(String, String), usize>,
}

// ---------------------------------------------------------------------------------------------
// Basic tier

#[derive(Debug, Clone, Default)]
pub(crate) struct BasicInfo {
    /// Kotlin package, Rust module path; Swift modules are derived from the path.
    pub package: Option<String>,
    /// Kotlin and Swift imports, Rust `use` paths (segments joined with `::`).
    pub imports: Vec<String>,
    /// Rust `mod x;` declarations.
    pub mods: Vec<String>,
    /// Kotlin and Swift top-level type names.
    pub type_names: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct FileSummary {
    pub lang: Lang,
    pub parse_status: ParseStatus,
    pub units: Vec<UnitDraft>,
    pub calls: Vec<CallSite>,
    pub entries: Vec<EntryCand>,
    pub sinks: Vec<SinkDraft>,
    pub markers: Vec<MarkerDraft>,
    pub ts: Option<TsInfo>,
    pub go: Option<GoInfo>,
    pub basic: Option<BasicInfo>,
}

impl FileSummary {
    pub(crate) fn empty(lang: Lang, parse_status: ParseStatus) -> Self {
        FileSummary {
            lang,
            parse_status,
            units: Vec::new(),
            calls: Vec::new(),
            entries: Vec::new(),
            sinks: Vec::new(),
            markers: Vec::new(),
            ts: None,
            go: None,
            basic: None,
        }
    }
}
