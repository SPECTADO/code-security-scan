// Stage-2 WebSocket methods (docs/api/ws-protocol.md § 8.1), merged into `Methods` in `methods.ts`.

import type * as T from "./types";
import type * as S from "./types.stage2";

type NoParams = Record<string, never> | undefined;

export interface Stage2Methods {
  "llm_connectors.list": { params: NoParams; result: S.LlmConnector[] };
  "llm_connectors.get": { params: T.IdParams; result: S.LlmConnector };
  "llm_connectors.create": { params: S.CreateLlmConnectorRequest; result: S.LlmConnector };
  "llm_connectors.update": { params: S.UpdateLlmConnectorParams; result: S.LlmConnector };
  "llm_connectors.delete": { params: T.IdParams; result: T.OkResponse };
  "llm_connectors.test": { params: T.IdParams; result: S.JobAccepted };
  "llm_models.list": { params: S.LlmModelListQuery; result: S.LlmModel[] };
  "llm_models.create": { params: S.CreateLlmModelRequest; result: S.LlmModel };
  "llm_models.update": { params: S.UpdateLlmModelParams; result: S.LlmModel };
  "llm_models.delete": { params: T.IdParams; result: T.OkResponse };
  "llm_models.import_prices": { params: S.ConnectorIdParams; result: S.JobAccepted };
  "agent_configs.get": { params: S.AgentConfigsQuery; result: S.AgentConfigsResponse };
  "agent_configs.put": { params: S.PutAgentConfigParams; result: S.AgentGroupConfig };
  "agent_configs.delete_override": { params: S.DeleteAgentOverrideParams; result: T.OkResponse };
  "scan_settings.get": { params: NoParams; result: S.ScanSettings };
  "scan_settings.put": { params: S.UpdateScanSettingsRequest; result: S.ScanSettings };
  "projects.scan_config.get": { params: T.ProjectIdParams; result: S.ProjectScanConfig };
  "projects.scan_config.put": {
    params: S.UpdateProjectScanConfigParams;
    result: S.ProjectScanConfig;
  };
  "projects.registries.list": { params: T.ProjectIdParams; result: S.ProjectRegistry[] };
  "projects.registries.put": { params: S.PutRegistryParams; result: S.ProjectRegistry };
  "projects.registries.delete": { params: T.IdParams; result: T.OkResponse };
  "projects.schedules.list": { params: T.ProjectIdParams; result: S.ScanSchedule[] };
  "projects.schedules.put": { params: S.PutScheduleParams; result: S.ScanSchedule };
  "projects.schedules.delete": { params: T.IdParams; result: T.OkResponse };
  "scans.list": { params: S.ScanListQuery; result: S.ScanListResponse };
  "scans.get": { params: T.IdParams; result: S.Scan };
  "scans.start": { params: S.StartScanParams; result: S.Scan };
  "scans.availability": { params: S.ScanAvailabilityQuery; result: S.ScanAvailability };
  "scans.targeted_preview": { params: S.TargetedPreviewQuery; result: S.TargetedPreview };
  "scans.checks": { params: S.ScanChecksQuery; result: S.ScanChecks };
  "scans.cancel": { params: T.IdParams; result: S.Scan };
  "scans.continue": { params: S.ContinueScanParams; result: S.Scan };
  "scans.coverage": { params: S.ScanCoverageQuery; result: S.ScanCoverageResponse };
  "scans.candidates": { params: S.ScanItemsQuery; result: T.Page<S.Candidate> };
  "scans.analyser_hits": { params: S.AnalyserHitsQuery; result: T.Page<S.AnalyserHitInfo> };
  "scans.usage": { params: T.IdParams; result: S.ScanUsage };
  "scans.llm_calls": { params: S.LlmCallsQuery; result: S.LlmCallsResponse };
  "scans.llm_payload.get": { params: S.LlmPayloadParams; result: S.LlmPayload };
  "findings.list": { params: S.FindingListQuery; result: T.Page<S.FindingListItem> };
  "findings.counts": { params: S.FindingCountsQuery; result: S.FindingCounts };
  "findings.get": { params: S.FindingGetParams; result: S.Finding };
  "findings.history": { params: S.FindingHistoryQuery; result: S.FindingHistoryResponse };
  "findings.comments.list": { params: T.IdParams; result: S.FindingComment[] };
  "findings.comments.create": { params: S.CreateFindingCommentParams; result: S.FindingComment };
  "findings.set_state": { params: S.SetFindingStateParams; result: S.Finding };
  "findings.assign": { params: S.AssignFindingParams; result: S.Finding };
  "findings.resolve_review": { params: S.ResolveReviewParams; result: S.Finding };
  "findings.reverify": { params: S.ReverifyParams; result: S.Scan };
  "findings.severity.propose": { params: S.ProposeSeverityParams; result: S.SeverityOverride };
  "findings.severity.decide": { params: S.DecideSeverityParams; result: S.SeverityOverride };
  "findings.severity.withdraw": { params: T.IdParams; result: S.SeverityOverride };
  "findings.test.get": { params: T.IdParams; result: S.FindingTestResponse };
  "threat_models.get": { params: S.ThreatModelGetParams; result: S.ThreatModelVersion };
  "threat_models.versions": { params: T.ProjectIdParams; result: S.ThreatModelVersionSummary[] };
  "threat_models.diff": { params: S.ThreatModelDiffParams; result: S.ThreatModelDiff };
  "threat_models.approve": { params: S.ApproveThreatModelParams; result: S.ThreatModelVersion };
  "threat_models.reject": { params: S.RejectThreatModelParams; result: S.ThreatModelVersion };
  "threat_models.edit": { params: S.EditThreatModelParams; result: S.ThreatModelVersion };
  "threat_models.change_requests.list": {
    params: S.ChangeRequestListQuery;
    result: S.ThreatModelChangeRequest[];
  };
  "threat_models.change_requests.create": {
    params: S.CreateChangeRequestParams;
    result: S.ThreatModelChangeRequest;
  };
  "threat_models.change_requests.decide": {
    params: S.DecideChangeRequestParams;
    result: S.ThreatModelChangeRequest;
  };
  "verdict_cache.invalidate": { params: T.ProjectIdParams; result: S.VerdictCacheInvalidated };
  // Archived projects and the repository access check (docs/design/stage2.md § 35.5)
  "projects.archived.list": {
    params: T.ArchivedProjectListQuery;
    result: T.Page<T.ArchivedProject>;
  };
  "projects.restore": { params: T.IdParams; result: T.Project };
  "projects.delete": { params: T.DeleteProjectParams; result: T.ProjectDeleted };
  "projects.repo_access.check": { params: T.ProjectIdParams; result: T.RepoAccessCheckAccepted };
}

export const STAGE2_METHOD_NAMES = [
  "llm_connectors.list",
  "llm_connectors.get",
  "llm_connectors.create",
  "llm_connectors.update",
  "llm_connectors.delete",
  "llm_connectors.test",
  "llm_models.list",
  "llm_models.create",
  "llm_models.update",
  "llm_models.delete",
  "llm_models.import_prices",
  "agent_configs.get",
  "agent_configs.put",
  "agent_configs.delete_override",
  "scan_settings.get",
  "scan_settings.put",
  "projects.scan_config.get",
  "projects.scan_config.put",
  "projects.registries.list",
  "projects.registries.put",
  "projects.registries.delete",
  "projects.schedules.list",
  "projects.schedules.put",
  "projects.schedules.delete",
  "scans.list",
  "scans.get",
  "scans.start",
  "scans.availability",
  "scans.targeted_preview",
  "scans.checks",
  "scans.cancel",
  "scans.continue",
  "scans.coverage",
  "scans.candidates",
  "scans.analyser_hits",
  "scans.usage",
  "scans.llm_calls",
  "scans.llm_payload.get",
  "findings.list",
  "findings.counts",
  "findings.get",
  "findings.history",
  "findings.comments.list",
  "findings.comments.create",
  "findings.set_state",
  "findings.assign",
  "findings.resolve_review",
  "findings.reverify",
  "findings.severity.propose",
  "findings.severity.decide",
  "findings.severity.withdraw",
  "findings.test.get",
  "threat_models.get",
  "threat_models.versions",
  "threat_models.diff",
  "threat_models.approve",
  "threat_models.reject",
  "threat_models.edit",
  "threat_models.change_requests.list",
  "threat_models.change_requests.create",
  "threat_models.change_requests.decide",
  "verdict_cache.invalidate",
  "projects.archived.list",
  "projects.restore",
  "projects.delete",
  "projects.repo_access.check",
] as const;
