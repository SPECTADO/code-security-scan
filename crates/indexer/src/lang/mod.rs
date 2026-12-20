//! Language extractors: one tree-sitter pass per file producing a [`FileSummary`].

pub(crate) mod basic;
pub(crate) mod go;
pub(crate) mod ts;

use std::collections::HashMap;

use tree_sitter::Node;

use crate::model::{CallSite, Callee, FileSummary, Lang, MarkerDraft, SinkDraft, UnitDraft};
use crate::syntax::{clip, end_line, line, squash, text};
use crate::{MarkerKind, Options, ParseStatus, UnitKind};

/// Maximum lengths written to the index (schema `index.v1`; the database bounds are bytes).
pub(crate) const MAX_NAME: usize = 1000;
pub(crate) const MAX_QUALIFIED: usize = 1500;
pub(crate) const MAX_ROUTE: usize = 2000;
pub(crate) const MAX_DETAIL: usize = 500;
pub(crate) const MAX_CALLEE: usize = 500;

/// Facts about the file's surroundings passed to the extractors.
#[derive(Debug, Clone, Default)]
pub(crate) struct FileCtx {
    pub is_test: bool,
    /// Dependencies of the nearest `package.json` (TS/JS framework attribution).
    pub deps: Vec<String>,
}

/// State shared by every extractor: the summary under construction and the unit stack.
pub(crate) struct Base<'a> {
    pub src: &'a [u8],
    pub path: &'a str,
    pub module: String,
    pub sep: &'static str,
    pub sum: FileSummary,
    pub stack: Vec<usize>,
    pub qnames: HashMap<String, u32>,
    pub opts: &'a Options,
    pub ctx: &'a FileCtx,
}

impl<'a> Base<'a> {
    pub(crate) fn new(
        src: &'a [u8],
        path: &'a str,
        lang: Lang,
        module: String,
        sep: &'static str,
        opts: &'a Options,
        ctx: &'a FileCtx,
    ) -> Self {
        let mut sum = FileSummary::empty(lang, ParseStatus::Ok);
        let lines = src.iter().filter(|&&b| b == b'\n').count() as u32 + 1;
        sum.units.push(UnitDraft {
            kind: UnitKind::Module,
            name: clip(crate::fsutil::file_name(path), MAX_NAME),
            qualified_name: clip(path, MAX_QUALIFIED),
            start_line: 1,
            end_line: lines.max(1),
            start_byte: 0,
            end_byte: src.len() as u64,
            body_hash: crate::fsutil::norm_hash(src),
            exported: false,
            parent: None,
            local_name: None,
            owner: None,
            vars: HashMap::new(),
        });
        Base {
            src,
            path,
            module,
            sep,
            sum,
            stack: Vec::new(),
            qnames: HashMap::new(),
            opts,
            ctx,
        }
    }

    /// The unit code is currently attributed to (the module unit at top level).
    pub(crate) fn cur(&self) -> usize {
        self.stack.last().copied().unwrap_or(0)
    }

    pub(crate) fn parent(&self) -> Option<usize> {
        self.stack.last().copied()
    }

    pub(crate) fn text(&self, n: Node) -> String {
        text(n, self.src).into_owned()
    }

    pub(crate) fn partial(&mut self) {
        if self.sum.parse_status == ParseStatus::Ok {
            self.sum.parse_status = ParseStatus::Partial;
        }
    }

    /// Adds a unit spanning `node`. Returns `None` when the per-file cap is reached.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_unit(
        &mut self,
        node: Node,
        kind: UnitKind,
        name: &str,
        local_name: Option<String>,
        owner: Option<String>,
        exported: bool,
    ) -> Option<usize> {
        if self.sum.units.len() >= self.opts.max_units_per_file {
            self.partial();
            return None;
        }
        let parent = self.parent();
        let base = match parent {
            Some(p) => self.sum.units[p].qualified_name.clone(),
            None => self.module.clone(),
        };
        let mut q = String::new();
        if !base.is_empty() {
            q.push_str(&base);
            q.push_str(self.sep);
        }
        if let Some(o) = &owner {
            q.push_str(o);
            q.push_str(self.sep);
        }
        q.push_str(name);
        let mut q = clip(&q, MAX_QUALIFIED - 8);
        let n = self.qnames.entry(q.clone()).or_insert(0);
        *n += 1;
        if *n > 1 {
            q = format!("{q}#{n}");
        }
        let s = node.start_byte().min(self.src.len());
        let e = node.end_byte().min(self.src.len()).max(s);
        let idx = self.sum.units.len();
        self.sum.units.push(UnitDraft {
            kind,
            name: clip(name, MAX_NAME),
            qualified_name: q,
            start_line: line(node),
            end_line: end_line(node),
            start_byte: s as u64,
            end_byte: e as u64,
            body_hash: crate::fsutil::norm_hash(&self.src[s..e]),
            exported,
            parent,
            local_name,
            owner,
            vars: HashMap::new(),
        });
        Some(idx)
    }

    pub(crate) fn add_call(&mut self, callee: Callee, is_ref: bool) {
        if self.sum.calls.len() >= self.opts.max_calls_per_file {
            self.partial();
            return;
        }
        let unit = self.cur();
        self.sum.calls.push(CallSite {
            unit,
            callee,
            is_ref,
        });
    }

    pub(crate) fn add_sink(&mut self, n: Node, kind: &str, callee: Option<String>, rule_id: &str) {
        if self.sum.sinks.len() >= self.opts.max_calls_per_file {
            return;
        }
        let unit = self.cur();
        self.sum.sinks.push(SinkDraft {
            unit,
            line: line(n),
            kind: clip(kind, 64),
            callee: callee
                .filter(|c| !c.is_empty())
                .map(|c| clip(&c, MAX_CALLEE)),
            rule_id: clip(rule_id, 200),
        });
    }

    /// Records a middleware registration as a `control` marker when its text matches a control
    /// category. `default_category` is used when no pattern matches (`None` = no marker).
    pub(crate) fn control(
        &mut self,
        n: Node,
        lang_prefix: &str,
        default_category: Option<&str>,
    ) -> bool {
        let t = squash(&self.text(n));
        let r = crate::rules::rules();
        let Some(cat) = r.control_category(&t).or(default_category) else {
            return false;
        };
        if self.sum.markers.len() >= self.opts.max_markers_per_file * 4 {
            return true;
        }
        let unit = Some(self.cur());
        self.sum.markers.push(MarkerDraft {
            line: line(n),
            kind: MarkerKind::Control,
            rule_id: format!("{lang_prefix}.control.{cat}"),
            detail: Some(clip(&format!("{cat}: {}", clip(&t, 300)), MAX_DETAIL)),
            unit,
        });
        true
    }

    pub(crate) fn finish(self) -> FileSummary {
        self.sum
    }
}

/// Segments of a dotted call path (`a.b(c).d` -> `[a, b, d]`); the callee recorded for sinks is
/// the last two.
pub(crate) fn callee_label(segs: &[String]) -> Option<String> {
    match segs.len() {
        0 => None,
        1 => Some(segs[0].clone()),
        n => Some(format!("{}.{}", segs[n - 2], segs[n - 1])),
    }
}
