import { CheckIcon, CopyIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";

/** Copies `text` to the clipboard and confirms with "Copied" for a moment. */
export function CopyButton({
  text,
  label,
  variant = "secondary",
  className,
}: {
  text: string;
  label: string;
  variant?: "secondary" | "ghost";
  className?: string;
}) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const h = setTimeout(() => setCopied(false), 1800);
    return () => clearTimeout(h);
  }, [copied]);
  return (
    <Button
      variant={variant}
      size="sm"
      className={className}
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(
          () => setCopied(true),
          () => undefined,
        );
      }}
    >
      {copied ? <CheckIcon className="text-state-ok" /> : <CopyIcon />}
      {copied ? t("common.copied") : label}
    </Button>
  );
}
