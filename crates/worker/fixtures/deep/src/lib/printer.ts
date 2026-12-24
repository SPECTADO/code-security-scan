import { exec, execFile } from "node:child_process";
import { promisify } from "node:util";

const run = promisify(exec);
const runFile = promisify(execFile);

export async function sendToPrinter(printer: string, copies: number, file: string) {
  await run(`lp -d ${printer} -n ${copies} ${file}`);
}

export async function renderPreview(text: string) {
  const args = ["--width", "400", "--height", "200", "--text", text];
  const { stdout } = await runFile("label-preview", args, { encoding: "buffer" });
  return stdout;
}
