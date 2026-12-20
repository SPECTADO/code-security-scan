import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router";
import { Spinner } from "@/components/feedback/Spinner";
import { AuthStep, RequireAdmin, RequireFull } from "./guards";

// Two lazy chunks: the sign-in flow (with the QR encoder) and the signed-in app. A visitor on the
// sign-in page does not download the app, and a signed-in user does not download the auth flow.
const auth = () => import("./authChunk");
const app = () => import("./appChunk");
const SetupPage = lazy(() => auth().then((m) => ({ default: m.SetupPage })));
const SignInPage = lazy(() => auth().then((m) => ({ default: m.SignInPage })));
const SecondFactorPage = lazy(() => auth().then((m) => ({ default: m.SecondFactorPage })));
const PasswordChangePage = lazy(() => auth().then((m) => ({ default: m.PasswordChangePage })));
const TotpEnrolPage = lazy(() => auth().then((m) => ({ default: m.TotpEnrolPage })));
const AppShell = lazy(() => app().then((m) => ({ default: m.AppShell })));
const ProjectListPage = lazy(() => app().then((m) => ({ default: m.ProjectListPage })));
const ProjectDetailPage = lazy(() => app().then((m) => ({ default: m.ProjectDetailPage })));
const NotFoundPage = lazy(() => app().then((m) => ({ default: m.NotFoundPage })));
const AccountPage = lazy(() => app().then((m) => ({ default: m.AccountPage })));
const UsersPage = lazy(() => app().then((m) => ({ default: m.UsersPage })));
const UserDetailPage = lazy(() => app().then((m) => ({ default: m.UserDetailPage })));
const GithubCredentialsPage = lazy(() => app().then((m) => ({ default: m.GithubCredentialsPage })));
const AuditLogPage = lazy(() => app().then((m) => ({ default: m.AuditLogPage })));
// Stage 2 (docs/design/stage2.md § 22): stubs until WP9 builds the screens.
const LlmConnectorsPage = lazy(() => app().then((m) => ({ default: m.LlmConnectorsPage })));
const AgentGroupsPage = lazy(() => app().then((m) => ({ default: m.AgentGroupsPage })));
const ScanSettingsPage = lazy(() => app().then((m) => ({ default: m.ScanSettingsPage })));

function Loading() {
  return (
    <div className="flex min-h-dvh items-center justify-center bg-background" aria-busy="true">
      <Spinner className="text-muted-foreground" />
    </div>
  );
}

export function AppRoutes() {
  return (
    <Suspense fallback={<Loading />}>
      <Routes>
        <Route
          path="/setup"
          element={
            <AuthStep state="setup">
              <SetupPage />
            </AuthStep>
          }
        />
        <Route
          path="/sign-in"
          element={
            <AuthStep state={null}>
              <SignInPage />
            </AuthStep>
          }
        />
        <Route
          path="/sign-in/second-factor"
          element={
            <AuthStep state="pending_second_factor">
              <SecondFactorPage />
            </AuthStep>
          }
        />
        <Route
          path="/sign-in/password"
          element={
            <AuthStep state="pending_password_change">
              <PasswordChangePage />
            </AuthStep>
          }
        />
        <Route
          path="/sign-in/totp"
          element={
            <AuthStep state="pending_totp_enrolment">
              <TotpEnrolPage />
            </AuthStep>
          }
        />
        <Route
          element={
            <RequireFull>
              <AppShell />
            </RequireFull>
          }
        >
          <Route index element={<Navigate to="/projects" replace />} />
          <Route path="/projects" element={<ProjectListPage />} />
          <Route path="/projects/:id/*" element={<ProjectDetailPage />} />
          <Route path="/account/*" element={<AccountPage />} />
          {/* Administration: non-admins get the not-found page (the API refuses them anyway). */}
          <Route
            path="/admin/users"
            element={
              <RequireAdmin fallback={<NotFoundPage />}>
                <UsersPage />
              </RequireAdmin>
            }
          />
          <Route
            path="/admin/users/:id"
            element={
              <RequireAdmin fallback={<NotFoundPage />}>
                <UserDetailPage />
              </RequireAdmin>
            }
          />
          <Route
            path="/admin/github"
            element={
              <RequireAdmin fallback={<NotFoundPage />}>
                <GithubCredentialsPage />
              </RequireAdmin>
            }
          />
          <Route
            path="/admin/audit"
            element={
              <RequireAdmin fallback={<NotFoundPage />}>
                <AuditLogPage />
              </RequireAdmin>
            }
          />
          <Route
            path="/admin/llm"
            element={
              <RequireAdmin fallback={<NotFoundPage />}>
                <LlmConnectorsPage />
              </RequireAdmin>
            }
          />
          <Route
            path="/admin/llm/groups"
            element={
              <RequireAdmin fallback={<NotFoundPage />}>
                <AgentGroupsPage />
              </RequireAdmin>
            }
          />
          <Route
            path="/admin/scan-settings"
            element={
              <RequireAdmin fallback={<NotFoundPage />}>
                <ScanSettingsPage />
              </RequireAdmin>
            }
          />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </Suspense>
  );
}
