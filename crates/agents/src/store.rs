//! What the agents read besides the source files: the code index of the scan's snapshot, the
//! scan's analyser hits, the finding a task is about, and the scan's masking set.
//!
//! [`SnapshotStore`] is the seam: [`PgStore`] reads the database through the repositories of
//! `app_core::repo` (index and analysers: WP5; findings: WP7), [`MemoryStore`] serves tests and
//! tools from rows held in memory. [`View`] caches the index lookups of one task.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};

use api_types::findings::{ExploitPath, FindingFacts};
use app_core::domain::{AgentClass, AnalyserTool, FindingOutcome, MarkerKind, Severity};
use app_core::findings::fingerprint::unit_ref;
use app_core::repo::analysers::{AnalyserHitRow, HitFilter};
use app_core::repo::findings::{ControlRow, EvidenceRow};
use app_core::repo::index::{
    CodeEdgeRow, CodeFileRow, CodeMarkerRow, CodeSinkRow, CodeUnitRow, EntryPointRow, IndexImport,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::AgentError;

/// The finding a Critic re-examination, a test writer or the Reporter works on.
#[derive(Debug, Clone, PartialEq)]
pub struct FindingContext {
    pub id: Uuid,
    pub agent_class: AgentClass,
    pub cwe: String,
    pub title: String,
    pub file_path: String,
    pub symbol: Option<String>,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub entry_points: Vec<String>,
    pub context_unit_refs: Vec<String>,
    pub outcome: FindingOutcome,
    pub severity: Severity,
    pub facts: Option<FindingFacts>,
    pub exploit_path: Option<ExploitPath>,
    /// Excerpts cut by the worker from the snapshot (already masked when stored).
    pub evidence: Vec<EvidenceRow>,
    pub controls: Vec<ControlRow>,
}

fn store_err(e: impl std::fmt::Display) -> AgentError {
    AgentError::Tool(format!("store: {e}"))
}

/// Read access the agents need (all read-only).
#[async_trait::async_trait]
pub trait SnapshotStore: Send + Sync {
    async fn files(&self, snapshot_id: Uuid) -> Result<Vec<CodeFileRow>, AgentError>;
    async fn units_of_file(
        &self,
        snapshot_id: Uuid,
        file_id: i64,
    ) -> Result<Vec<CodeUnitRow>, AgentError>;
    /// Direct callers (`incoming`) or callees.
    async fn neighbours(
        &self,
        snapshot_id: Uuid,
        unit_id: i64,
        incoming: bool,
    ) -> Result<Vec<CodeUnitRow>, AgentError>;
    async fn entry_points(&self, snapshot_id: Uuid) -> Result<Vec<EntryPointRow>, AgentError>;
    /// Every unit of the snapshot (to find the file of a unit id).
    async fn all_units(&self, snapshot_id: Uuid) -> Result<Vec<CodeUnitRow>, AgentError>;
    async fn markers(
        &self,
        snapshot_id: Uuid,
        kind: Option<MarkerKind>,
    ) -> Result<Vec<CodeMarkerRow>, AgentError>;
    async fn sinks_at(
        &self,
        snapshot_id: Uuid,
        path: &str,
        from: i32,
        to: i32,
    ) -> Result<Vec<CodeSinkRow>, AgentError>;
    /// Hits of `scan_id` with these ids (others are ignored).
    async fn analyser_hits(
        &self,
        scan_id: Uuid,
        ids: &[i64],
    ) -> Result<Vec<AnalyserHitRow>, AgentError>;
    async fn finding(&self, finding_id: Uuid) -> Result<Option<FindingContext>, AgentError>;
    /// Strings to mask in everything a prompt or a result of this scan contains
    /// ([`crate::mask`]).
    async fn masking_needles(
        &self,
        scan_id: Uuid,
        source_root: &Path,
    ) -> Result<Vec<String>, AgentError>;
}

/// Needles for the gitleaks hits of a scan, read from the snapshot (see [`crate::mask`]).
pub fn needles_for_hits(source_root: &Path, hits: &[AnalyserHitRow]) -> Vec<String> {
    let mut out = Vec::new();
    for h in hits {
        if h.hit.tool != AnalyserTool::Gitleaks {
            continue;
        }
        let (Some(s), e) = (h.hit.start_line, h.hit.end_line) else {
            continue;
        };
        let e = e.unwrap_or(s);
        let Ok(file) = crate::snapshot::read_text(source_root, &h.hit.file_path) else {
            continue;
        };
        out.extend(crate::mask::needles_from_lines(
            &file,
            u32::try_from(s).unwrap_or(0),
            u32::try_from(e).unwrap_or(0),
        ));
    }
    out
}

/// Extra needles per scan that the worker registers (registry tokens, gitleaks spans with
/// columns): shared by [`PgStore`] and [`MemoryStore`].
#[derive(Debug, Default, Clone)]
pub struct ExtraNeedles(Arc<Mutex<HashMap<Uuid, Vec<String>>>>);

impl ExtraNeedles {
    /// The map, also after a panic elsewhere poisoned the lock: masking must never be skipped.
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Vec<String>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn add(&self, scan_id: Uuid, needles: impl IntoIterator<Item = String>) {
        self.map().entry(scan_id).or_default().extend(needles);
    }

    /// Replaces the scan's needles in one step, so a concurrent prompt of the same scan never
    /// sees an empty set between a `clear` and an `add`.
    pub fn set(&self, scan_id: Uuid, needles: impl IntoIterator<Item = String>) {
        let needles: Vec<String> = needles.into_iter().collect();
        self.map().insert(scan_id, needles);
    }

    pub fn clear(&self, scan_id: Uuid) {
        self.map().remove(&scan_id);
    }

    fn get(&self, scan_id: Uuid) -> Vec<String> {
        self.map().get(&scan_id).cloned().unwrap_or_default()
    }
}

/// The database-backed store (worker role `scanner_worker`).
#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
    pub extra: ExtraNeedles,
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            extra: ExtraNeedles::default(),
        }
    }
}

#[async_trait::async_trait]
impl SnapshotStore for PgStore {
    async fn files(&self, snapshot_id: Uuid) -> Result<Vec<CodeFileRow>, AgentError> {
        app_core::repo::index::files(&self.pool, snapshot_id)
            .await
            .map_err(store_err)
    }

    async fn units_of_file(
        &self,
        snapshot_id: Uuid,
        file_id: i64,
    ) -> Result<Vec<CodeUnitRow>, AgentError> {
        app_core::repo::index::units_of_file(&self.pool, snapshot_id, file_id)
            .await
            .map_err(store_err)
    }

    async fn neighbours(
        &self,
        snapshot_id: Uuid,
        unit_id: i64,
        incoming: bool,
    ) -> Result<Vec<CodeUnitRow>, AgentError> {
        app_core::repo::index::neighbours(&self.pool, snapshot_id, unit_id, incoming)
            .await
            .map_err(store_err)
    }

    async fn entry_points(&self, snapshot_id: Uuid) -> Result<Vec<EntryPointRow>, AgentError> {
        app_core::repo::index::entry_points(&self.pool, snapshot_id)
            .await
            .map_err(store_err)
    }

    async fn all_units(&self, snapshot_id: Uuid) -> Result<Vec<CodeUnitRow>, AgentError> {
        Ok(app_core::repo::index::graph(&self.pool, snapshot_id)
            .await
            .map_err(store_err)?
            .units)
    }

    async fn markers(
        &self,
        snapshot_id: Uuid,
        kind: Option<MarkerKind>,
    ) -> Result<Vec<CodeMarkerRow>, AgentError> {
        app_core::repo::index::markers(&self.pool, snapshot_id, kind)
            .await
            .map_err(store_err)
    }

    async fn sinks_at(
        &self,
        snapshot_id: Uuid,
        path: &str,
        from: i32,
        to: i32,
    ) -> Result<Vec<CodeSinkRow>, AgentError> {
        app_core::repo::index::sinks_at(&self.pool, snapshot_id, path, from, to)
            .await
            .map_err(store_err)
    }

    async fn analyser_hits(
        &self,
        scan_id: Uuid,
        ids: &[i64],
    ) -> Result<Vec<AnalyserHitRow>, AgentError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        app_core::repo::analysers::hits_by_id(&self.pool, scan_id, ids)
            .await
            .map_err(store_err)
    }

    async fn finding(&self, finding_id: Uuid) -> Result<Option<FindingContext>, AgentError> {
        use app_core::repo::findings as f;
        let Some(row) = f::get(&self.pool, finding_id).await.map_err(store_err)? else {
            return Ok(None);
        };
        let evidence = f::evidence(&self.pool, finding_id)
            .await
            .map_err(store_err)?;
        let controls = f::controls(&self.pool, finding_id)
            .await
            .map_err(store_err)?;
        Ok(Some(FindingContext {
            id: row.id,
            agent_class: row.agent_class,
            cwe: row.cwe,
            title: row.title,
            file_path: row.file_path,
            symbol: row.symbol,
            start_line: row.start_line,
            end_line: row.end_line,
            entry_points: row.entry_points,
            context_unit_refs: row.context_unit_refs,
            outcome: row.outcome,
            severity: row.severity,
            facts: serde_json::from_value(row.facts).ok(),
            exploit_path: row
                .exploit_path
                .and_then(|v| serde_json::from_value(v).ok()),
            evidence,
            controls,
        }))
    }

    async fn masking_needles(
        &self,
        scan_id: Uuid,
        source_root: &Path,
    ) -> Result<Vec<String>, AgentError> {
        let filter = HitFilter {
            tool: Some(AnalyserTool::Gitleaks),
            disposition: None,
            path_prefix: None,
        };
        let (hits, _) = app_core::repo::analysers::list_hits(
            &self.pool,
            scan_id,
            &filter,
            analysers::MAX_HITS as u32,
            0,
        )
        .await
        .map_err(store_err)?;
        let mut out = needles_for_hits(source_root, &hits);
        out.extend(self.extra.get(scan_id));
        Ok(out)
    }
}

/// An in-memory store over one index snapshot (tests, tools, the benchmark).
#[derive(Debug, Default, Clone)]
pub struct MemoryStore {
    pub index: IndexImport,
    pub hits: Vec<AnalyserHitRow>,
    pub findings: Vec<FindingContext>,
    pub extra: ExtraNeedles,
}

impl MemoryStore {
    pub fn new(index: IndexImport) -> Self {
        Self {
            index,
            ..Self::default()
        }
    }

    fn unit_rows(&self, ids: impl Iterator<Item = i64>) -> Vec<CodeUnitRow> {
        let mut out: Vec<CodeUnitRow> = ids
            .filter_map(|id| self.index.units.iter().find(|u| u.id == id).cloned())
            .collect();
        out.sort_by_key(|u| u.id);
        out.dedup_by_key(|u| u.id);
        out
    }
}

#[async_trait::async_trait]
impl SnapshotStore for MemoryStore {
    async fn files(&self, _snapshot_id: Uuid) -> Result<Vec<CodeFileRow>, AgentError> {
        Ok(self.index.files.clone())
    }

    async fn units_of_file(
        &self,
        _snapshot_id: Uuid,
        file_id: i64,
    ) -> Result<Vec<CodeUnitRow>, AgentError> {
        Ok(self
            .index
            .units
            .iter()
            .filter(|u| u.file_id == file_id)
            .cloned()
            .collect())
    }

    async fn neighbours(
        &self,
        _snapshot_id: Uuid,
        unit_id: i64,
        incoming: bool,
    ) -> Result<Vec<CodeUnitRow>, AgentError> {
        let edges: &[CodeEdgeRow] = &self.index.edges;
        let ids = edges.iter().filter_map(|e| {
            if incoming && e.callee_id == unit_id {
                Some(e.caller_id)
            } else if !incoming && e.caller_id == unit_id {
                Some(e.callee_id)
            } else {
                None
            }
        });
        Ok(self.unit_rows(ids))
    }

    async fn entry_points(&self, _snapshot_id: Uuid) -> Result<Vec<EntryPointRow>, AgentError> {
        Ok(self.index.entry_points.clone())
    }

    async fn all_units(&self, _snapshot_id: Uuid) -> Result<Vec<CodeUnitRow>, AgentError> {
        Ok(self.index.units.clone())
    }

    async fn markers(
        &self,
        _snapshot_id: Uuid,
        kind: Option<MarkerKind>,
    ) -> Result<Vec<CodeMarkerRow>, AgentError> {
        Ok(self
            .index
            .markers
            .iter()
            .filter(|m| kind.is_none_or(|k| m.kind == k))
            .cloned()
            .collect())
    }

    async fn sinks_at(
        &self,
        _snapshot_id: Uuid,
        path: &str,
        from: i32,
        to: i32,
    ) -> Result<Vec<CodeSinkRow>, AgentError> {
        let Some(file) = self.index.files.iter().find(|f| f.path == path) else {
            return Ok(Vec::new());
        };
        let units: Vec<i64> = self
            .index
            .units
            .iter()
            .filter(|u| u.file_id == file.id)
            .map(|u| u.id)
            .collect();
        Ok(self
            .index
            .sinks
            .iter()
            .filter(|s| units.contains(&s.unit_id) && s.line >= from && s.line <= to)
            .cloned()
            .collect())
    }

    async fn analyser_hits(
        &self,
        scan_id: Uuid,
        ids: &[i64],
    ) -> Result<Vec<AnalyserHitRow>, AgentError> {
        Ok(self
            .hits
            .iter()
            .filter(|h| h.scan_id == scan_id && ids.contains(&h.id))
            .cloned()
            .collect())
    }

    async fn finding(&self, finding_id: Uuid) -> Result<Option<FindingContext>, AgentError> {
        Ok(self.findings.iter().find(|f| f.id == finding_id).cloned())
    }

    async fn masking_needles(
        &self,
        scan_id: Uuid,
        source_root: &Path,
    ) -> Result<Vec<String>, AgentError> {
        let hits: Vec<AnalyserHitRow> = self
            .hits
            .iter()
            .filter(|h| h.scan_id == scan_id)
            .cloned()
            .collect();
        let mut out = needles_for_hits(source_root, &hits);
        out.extend(self.extra.get(scan_id));
        Ok(out)
    }
}

/// A unit with its file.
#[derive(Debug, Clone, PartialEq)]
pub struct UnitAt {
    pub file: CodeFileRow,
    pub unit: CodeUnitRow,
}

impl UnitAt {
    /// `path#qualified_name` (§ 14.2, `findings::fingerprint::unit_ref`).
    pub fn unit_ref(&self) -> String {
        unit_ref(&self.file.path, &self.unit.qualified_name)
    }
}

/// Cached index lookups of one task.
pub struct View<'a> {
    store: &'a dyn SnapshotStore,
    snapshot_id: Uuid,
    files: Option<Vec<CodeFileRow>>,
    units: BTreeMap<i64, Vec<CodeUnitRow>>,
    unit_files: Option<HashMap<i64, i64>>,
}

impl<'a> View<'a> {
    pub fn new(store: &'a dyn SnapshotStore, snapshot_id: Uuid) -> Self {
        Self {
            store,
            snapshot_id,
            files: None,
            units: BTreeMap::new(),
            unit_files: None,
        }
    }

    pub fn store(&self) -> &'a dyn SnapshotStore {
        self.store
    }

    pub fn snapshot_id(&self) -> Uuid {
        self.snapshot_id
    }

    pub async fn files(&mut self) -> Result<&[CodeFileRow], AgentError> {
        if self.files.is_none() {
            let mut f = self.store.files(self.snapshot_id).await?;
            f.sort_by(|a, b| a.path.cmp(&b.path));
            self.files = Some(f);
        }
        Ok(self.files.as_deref().unwrap_or(&[]))
    }

    pub async fn file(&mut self, path: &str) -> Result<Option<CodeFileRow>, AgentError> {
        Ok(self.files().await?.iter().find(|f| f.path == path).cloned())
    }

    pub async fn file_by_id(&mut self, id: i64) -> Result<Option<CodeFileRow>, AgentError> {
        Ok(self.files().await?.iter().find(|f| f.id == id).cloned())
    }

    pub async fn units(&mut self, file_id: i64) -> Result<Vec<CodeUnitRow>, AgentError> {
        if !self.units.contains_key(&file_id) {
            let mut u = self.store.units_of_file(self.snapshot_id, file_id).await?;
            u.sort_by_key(|u| (u.start_line, u.id));
            self.units.insert(file_id, u);
        }
        Ok(self.units.get(&file_id).cloned().unwrap_or_default())
    }

    /// The unit named by `path#qualified_name`.
    pub async fn unit_by_ref(&mut self, r: &str) -> Result<Option<UnitAt>, AgentError> {
        let Some((path, qn)) = r.split_once('#') else {
            return Ok(None);
        };
        let Some(file) = self.file(path).await? else {
            return Ok(None);
        };
        let unit = self
            .units(file.id)
            .await?
            .into_iter()
            .find(|u| u.qualified_name == qn);
        Ok(unit.map(|unit| UnitAt { file, unit }))
    }

    pub async fn unit_by_id(
        &mut self,
        file_id: i64,
        id: i64,
    ) -> Result<Option<UnitAt>, AgentError> {
        let Some(file) = self.file_by_id(file_id).await? else {
            return Ok(None);
        };
        let unit = self.units(file_id).await?.into_iter().find(|u| u.id == id);
        Ok(unit.map(|unit| UnitAt { file, unit }))
    }

    /// The unit with this id, with its file.
    pub async fn unit_by_unit_id(&mut self, unit_id: i64) -> Result<Option<UnitAt>, AgentError> {
        if self.unit_files.is_none() {
            let all = self.store.all_units(self.snapshot_id).await?;
            self.unit_files = Some(all.iter().map(|u| (u.id, u.file_id)).collect());
        }
        let Some(file_id) = self
            .unit_files
            .as_ref()
            .and_then(|m| m.get(&unit_id))
            .copied()
        else {
            return Ok(None);
        };
        self.unit_by_id(file_id, unit_id).await
    }

    /// The innermost unit of `path` that contains `line` (smallest line span).
    pub async fn enclosing(&mut self, path: &str, line: i32) -> Result<Option<UnitAt>, AgentError> {
        let Some(file) = self.file(path).await? else {
            return Ok(None);
        };
        let unit = self
            .units(file.id)
            .await?
            .into_iter()
            .filter(|u| matches!((u.start_line, u.end_line), (Some(s), Some(e)) if s <= line && line <= e))
            .min_by_key(|u| {
                (
                    u.end_line.unwrap_or(i32::MAX) - u.start_line.unwrap_or(0),
                    u.id,
                )
            });
        Ok(unit.map(|unit| UnitAt { file, unit }))
    }

    /// Callers or callees of a unit, with their files.
    pub async fn neighbours(
        &mut self,
        unit: &UnitAt,
        incoming: bool,
    ) -> Result<Vec<UnitAt>, AgentError> {
        let rows = self
            .store
            .neighbours(self.snapshot_id, unit.unit.id, incoming)
            .await?;
        let mut out = Vec::new();
        for u in rows {
            if let Some(file) = self.file_by_id(u.file_id).await? {
                out.push(UnitAt { file, unit: u });
            }
        }
        out.sort_by_key(|a| a.unit_ref());
        Ok(out)
    }
}
