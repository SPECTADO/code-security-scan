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
const PlaceholderPage = lazy(() => app().then((m) => ({ default: m.PlaceholderPage })));
const NotFoundPage = lazy(() => app().then((m) => ({ default: m.NotFoundPage })));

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
          <Route path="/account" element={<PlaceholderPage titleKey="nav.account" />} />
          <Route
            path="/admin/users"
            element={
              <RequireAdmin>
                <PlaceholderPage titleKey="nav.users" />
              </RequireAdmin>
            }
          />
          <Route
            path="/admin/github"
            element={
              <RequireAdmin>
                <PlaceholderPage titleKey="nav.github_credentials" />
              </RequireAdmin>
            }
          />
          <Route
            path="/admin/audit"
            element={
              <RequireAdmin>
                <PlaceholderPage titleKey="nav.audit_log" />
              </RequireAdmin>
            }
          />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </Suspense>
  );
}
