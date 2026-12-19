import { useQueryClient } from "@tanstack/react-query";
import type { FormEvent } from "react";
import { useNavigate } from "react-router";
import { useRpcMutation } from "@/api/queries";
import { useToast } from "@/components/feedback/Toaster";
import { Button } from "@/components/ui/button";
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
import { Input, Textarea } from "@/components/ui/input";
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { fieldErrors } from "@/lib/errors";

export function CreateProjectDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const create = useRpcMutation("projects.create", {
    onSuccess: (p) => {
      void qc.invalidateQueries({ queryKey: ["projects.list"] });
      toast(t("create.created", { name: p.name }));
      onOpenChange(false);
      navigate(`/projects/${p.id}`);
    },
  });
  const fe = fieldErrors(t, create.error);

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const description = String(f.get("description") ?? "").trim();
    create.mutate({
      name: String(f.get("name") ?? "").trim(),
      repo_url: String(f.get("repo_url") ?? "").trim(),
      default_branch: String(f.get("default_branch") ?? "").trim() || null,
      description: description || null,
    });
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) create.reset();
        onOpenChange(o);
      }}
    >
      <DialogContent closeLabel={t("common.close")}>
        <form id="create-project-form" onSubmit={onSubmit} className="flex min-h-0 flex-col">
          <DialogHeader>
            <DialogTitle>{t("create.title")}</DialogTitle>
            <DialogDescription>{t("create.subtitle")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {create.error && Object.keys(fe).length === 0 ? (
              <FormError error={create.error} />
            ) : null}
            <Field id="cp-name" label={t("create.name")} error={fe.name ?? fe.slug}>
              <Input id="cp-name" name="name" required maxLength={200} autoComplete="off" />
            </Field>
            <Field
              id="cp-repo"
              label={t("create.repo_url")}
              help={t("create.repo_help")}
              error={fe.repo_url}
            >
              <Input
                id="cp-repo"
                name="repo_url"
                type="url"
                required
                placeholder="https://github.com/acme/payments-api"
                autoComplete="off"
                inputMode="url"
              />
            </Field>
            <Field id="cp-branch" label={t("create.branch")} error={fe.default_branch}>
              <Input
                id="cp-branch"
                name="default_branch"
                defaultValue="main"
                autoComplete="off"
                className="font-mono"
              />
            </Field>
            <Field
              id="cp-description"
              label={t("create.description")}
              optionalLabel={t("common.optional")}
              error={fe.description}
            >
              <Textarea id="cp-description" name="description" rows={3} maxLength={4000} />
            </Field>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => onOpenChange(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={create.isPending}>
              {create.isPending ? t("common.saving") : t("create.submit")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
