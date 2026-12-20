import { useQueryClient } from "@tanstack/react-query";
import { ArchiveIcon } from "lucide-react";
import { type FormEvent, type ReactNode, useState } from "react";
import { useNavigate } from "react-router";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { Project, UpdateProjectRequest } from "@/api/types";
import { useMe } from "@/app/session";
import { useToast } from "@/components/feedback/Toaster";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field } from "@/components/ui/field";
import { Input, NativeSelect, Textarea } from "@/components/ui/input";
import { FormError } from "@/features/auth/shared";
import { ProjectSettingsNav } from "@/features/projects/scanning";
import { useI18n } from "@/i18n";
import { fieldErrors } from "@/lib/errors";

function Section({ title, hint, children }: { title: string; hint: string; children: ReactNode }) {
  return (
    <div className="grid gap-4 py-6 first:pt-0 lg:grid-cols-[16rem_1fr] lg:gap-10">
      <div>
        <h3 className="text-sm font-semibold">{title}</h3>
        <p className="mt-1 text-[0.8125rem] text-muted-foreground">{hint}</p>
      </div>
      <div className="flex min-w-0 flex-col gap-4">{children}</div>
    </div>
  );
}

interface FormState {
  name: string;
  description: string;
  repo_url: string;
  default_branch: string;
  stage_url: string;
  output_language: string;
  github_credential_id: string;
}

function initial(p: Project): FormState {
  return {
    name: p.name,
    description: p.description,
    repo_url: p.repo_url,
    default_branch: p.default_branch,
    stage_url: p.stage_url ?? "",
    output_language: p.output_language,
    github_credential_id: p.github_credential?.id ?? "",
  };
}

/** Only the changed fields go into the patch; empty nullable fields are sent as `null` (clear). */
export function buildPatch(p: Project, f: FormState): UpdateProjectRequest {
  const before = initial(p);
  const patch: UpdateProjectRequest = {};
  if (f.name.trim() !== before.name) patch.name = f.name.trim();
  if (f.description.trim() !== before.description) patch.description = f.description.trim();
  if (f.repo_url.trim() !== before.repo_url) patch.repo_url = f.repo_url.trim();
  if (f.default_branch.trim() !== before.default_branch)
    patch.default_branch = f.default_branch.trim();
  if (f.output_language.trim() !== before.output_language)
    patch.output_language = f.output_language.trim();
  if (f.stage_url.trim() !== before.stage_url) patch.stage_url = f.stage_url.trim() || null;
  if (f.github_credential_id !== before.github_credential_id)
    patch.github_credential_id = f.github_credential_id || null;
  return patch;
}

export function SettingsTab({ project }: { project: Project }) {
  const { t } = useI18n();
  const toast = useToast();
  const me = useMe();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [form, setForm] = useState<FormState>(() => initial(project));
  const [archiveOpen, setArchiveOpen] = useState(false);
  const credentials = useRpc("github_credentials.list", undefined, {
    enabled: me.user.role === "admin",
  });
  const patch = buildPatch(project, form);
  const dirty = Object.keys(patch).length > 0;

  const update = useRpcMutation("projects.update", {
    onSuccess: (p) => {
      qc.setQueryData(["projects.get", { id: p.id }], p);
      void qc.invalidateQueries({ queryKey: ["projects.list"] });
      setForm(initial(p));
      toast(t("settings.saved"));
    },
  });
  const archive = useRpcMutation("projects.archive", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects.list"] });
      toast(t("settings.archived", { name: project.name }));
      navigate("/projects", { replace: true });
    },
  });
  const fe = fieldErrors(t, update.error);
  const set = (k: keyof FormState) => (e: { target: { value: string } }) =>
    setForm((f) => ({ ...f, [k]: e.target.value }));

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (dirty) update.mutate({ id: project.id, patch });
  };

  return (
    <div className="flex flex-col gap-6">
      <ProjectSettingsNav project={project} />
      <Card>
        <form onSubmit={onSubmit}>
          <div className="px-5 pt-6 sm:px-6">
            {update.error && Object.keys(fe).length === 0 ? (
              <FormError error={update.error} />
            ) : null}
            <div className="divide-y divide-border">
              <Section title={t("settings.general")} hint={t("settings.general_hint")}>
                <Field id="s-name" label={t("settings.name")} error={fe.name}>
                  <Input
                    id="s-name"
                    name="name"
                    value={form.name}
                    onChange={set("name")}
                    required
                    maxLength={200}
                    autoComplete="off"
                  />
                </Field>
                <Field id="s-description" label={t("settings.description")} error={fe.description}>
                  <Textarea
                    id="s-description"
                    name="description"
                    value={form.description}
                    onChange={set("description")}
                    rows={3}
                    maxLength={4000}
                  />
                </Field>
                <div className="grid gap-4 sm:grid-cols-[1fr_12rem]">
                  <Field id="s-repo" label={t("settings.repo_url")} error={fe.repo_url}>
                    <Input
                      id="s-repo"
                      name="repo_url"
                      type="url"
                      value={form.repo_url}
                      onChange={set("repo_url")}
                      required
                      autoComplete="off"
                    />
                  </Field>
                  <Field id="s-branch" label={t("settings.branch")} error={fe.default_branch}>
                    <Input
                      id="s-branch"
                      name="default_branch"
                      value={form.default_branch}
                      onChange={set("default_branch")}
                      required
                      className="font-mono"
                      autoComplete="off"
                    />
                  </Field>
                </div>
              </Section>
              <Section title={t("settings.scanning")} hint={t("settings.scanning_hint")}>
                <Field
                  id="s-stage"
                  label={t("settings.stage_url")}
                  help={t("settings.stage_help")}
                  error={fe.stage_url}
                  optionalLabel={t("common.optional")}
                >
                  <Input
                    id="s-stage"
                    name="stage_url"
                    type="url"
                    value={form.stage_url}
                    onChange={set("stage_url")}
                    placeholder="https://stage.example.com"
                    autoComplete="off"
                  />
                </Field>
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field
                    id="s-lang"
                    label={t("settings.language")}
                    help={t("settings.language_help")}
                    error={fe.output_language}
                  >
                    <Input
                      id="s-lang"
                      name="output_language"
                      value={form.output_language}
                      onChange={set("output_language")}
                      required
                      pattern="[a-z]{2}(-[A-Z]{2})?"
                      className="font-mono"
                      autoComplete="off"
                    />
                  </Field>
                  {me.user.role === "admin" ? (
                    <Field
                      id="s-cred"
                      label={t("settings.credential")}
                      error={fe.github_credential_id}
                    >
                      <NativeSelect
                        id="s-cred"
                        name="github_credential_id"
                        value={form.github_credential_id}
                        onChange={set("github_credential_id")}
                      >
                        <option value="">{t("settings.no_credential")}</option>
                        {(credentials.data ?? []).map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.name} (…{c.token_hint})
                          </option>
                        ))}
                        {project.github_credential &&
                        !credentials.data?.some((c) => c.id === project.github_credential?.id) ? (
                          <option value={project.github_credential.id}>
                            {project.github_credential.name}
                          </option>
                        ) : null}
                      </NativeSelect>
                    </Field>
                  ) : null}
                </div>
              </Section>
            </div>
          </div>
          <div className="flex items-center justify-end gap-2 rounded-b-xl border-t border-border bg-muted/40 px-5 py-3 sm:px-6">
            <Button
              variant="ghost"
              disabled={!dirty || update.isPending}
              onClick={() => setForm(initial(project))}
            >
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={!dirty || update.isPending}>
              {update.isPending ? t("common.saving") : t("common.save")}
            </Button>
          </div>
        </form>
      </Card>

      <Card className="border-destructive/30 dark:border-destructive/35">
        <div className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <div>
            <h3 className="text-sm font-semibold">{t("settings.archive")}</h3>
            <p className="mt-0.5 max-w-xl text-[0.8125rem] text-muted-foreground">
              {t("settings.archive_hint")}
            </p>
          </div>
          <Button
            variant="destructive-outline"
            onClick={() => setArchiveOpen(true)}
            className="shrink-0"
          >
            <ArchiveIcon /> {t("settings.archive")}
          </Button>
        </div>
      </Card>

      <Dialog
        open={archiveOpen}
        onOpenChange={(o) => {
          setArchiveOpen(o);
          if (!o) archive.reset();
        }}
      >
        <DialogContent closeLabel={t("common.close")}>
          <DialogHeader>
            <DialogTitle>{t("settings.archive_title", { name: project.name })}</DialogTitle>
            <DialogDescription>{t("settings.archive_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody>
            <FormError error={archive.error} />
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => setArchiveOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={archive.isPending}
              onClick={() => archive.mutate({ id: project.id })}
            >
              {t("settings.archive")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
