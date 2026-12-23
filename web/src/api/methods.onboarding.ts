// WebSocket methods of the LLM settings and the project profile (docs/api/ws-protocol.md
// § 8.1, docs/design/stage2.md § 30.13, § 31.11, § 34.16), merged into `Methods` in `methods.ts`.

import type * as T from "./types";
import type * as O from "./types.onboarding";
import type * as S from "./types.stage2";

type NoParams = Record<string, never> | undefined;

export interface OnboardingMethods {
  "llm_connectors.list_models": { params: T.IdParams; result: S.JobAccepted };
  "llm_connectors.provider_models": {
    params: O.ProviderModelsQuery;
    result: O.ProviderModelList;
  };
  "llm_models.import": { params: O.ImportModelsParams; result: O.ImportModelsResult };
  "llm_probe.get": { params: T.IdParams; result: O.ProbeRun };
  "llm_connectors.put_back": { params: T.IdParams; result: S.ConnectorHealth };
  "llm_connectors.clear_failure": { params: T.IdParams; result: S.LlmConnector };
  "llm_models.put_back": { params: T.IdParams; result: S.ModelHealth };
  "llm_models.evaluate": { params: O.EvaluateModelsParams; result: O.EvaluateModelsResult };
  "llm_models.evaluate_missing": { params: NoParams; result: O.EvaluateMissingResult };
  "llm_models.evaluation_cancel": {
    params: O.EvaluationCancelParams;
    result: S.ModelEvaluation;
  };
  "llm_activity.get": { params: NoParams; result: O.LlmActivity };
  "llm_settings.get": { params: NoParams; result: O.LlmSettings };
  "llm_settings.update": { params: O.UpdateLlmSettingsParams; result: O.LlmSettings };
  "llm_assignment.propose": {
    params: O.ProposeAssignmentParams;
    result: O.AssignmentProposal;
  };
  "llm_assignment.get": { params: O.AssignmentGetParams; result: O.AssignmentGetResult };
  "llm_assignment.apply": { params: O.ApplyAssignmentParams; result: S.AgentConfigsResponse };
  "llm_assignment.discard": { params: O.DiscardAssignmentParams; result: O.AssignmentProposal };
  "llm_assignment.removals": { params: NoParams; result: O.AssignmentRemovals };
  "llm_decision_model.set": {
    params: O.SetDecisionModelParams;
    result: O.DecisionModelSummary;
  };
  "projects.profile.get": { params: O.ProfileGetParams; result: O.ProfileResponse };
  "projects.profile.versions": { params: T.ProjectIdParams; result: O.ProfileVersionSummary[] };
  "projects.profile.refresh": { params: O.RefreshProfileParams; result: S.JobAccepted };
  "projects.profile.cancel": { params: T.ProjectIdParams; result: T.OkResponse };
}

export const ONBOARDING_METHOD_NAMES = [
  "llm_connectors.list_models",
  "llm_connectors.provider_models",
  "llm_models.import",
  "llm_probe.get",
  "llm_connectors.put_back",
  "llm_connectors.clear_failure",
  "llm_models.put_back",
  "llm_models.evaluate",
  "llm_models.evaluate_missing",
  "llm_models.evaluation_cancel",
  "llm_activity.get",
  "llm_settings.get",
  "llm_settings.update",
  "llm_assignment.propose",
  "llm_assignment.get",
  "llm_assignment.apply",
  "llm_assignment.discard",
  "llm_assignment.removals",
  "llm_decision_model.set",
  "projects.profile.get",
  "projects.profile.versions",
  "projects.profile.refresh",
  "projects.profile.cancel",
] as const;
