// Removes the run directory (throwaway cert, master key, database) that
// e2e/iam.ts created for this run.
import { rmSync } from "node:fs";

export default function teardown() {
  const dir = process.env.IAM_E2E_DIR;
  if (dir) {
    rmSync(dir, { recursive: true, force: true });
  }
}
