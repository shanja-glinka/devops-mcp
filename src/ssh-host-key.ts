import { lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHash, timingSafeEqual } from "node:crypto";

const OPENSSH_SHA256 = /^SHA256:([A-Za-z0-9+/]{43})$/;

/** Validate the OpenSSH `SHA256:...` host-key fingerprint representation. */
export function normalizeSshHostFingerprint(value: string): string {
  const normalized = value.trim().replace(/=+$/, "");
  if (!OPENSSH_SHA256.test(normalized)) {
    throw new Error(
      "SSH host fingerprint must use the OpenSSH SHA256:<base64> format (for example, output from `ssh-keyscan ... | ssh-keygen -lf -`).",
    );
  }
  return normalized;
}

export function sshHostFingerprint(hostKey: Buffer): string {
  return `SHA256:${createHash("sha256").update(hostKey).digest("base64").replace(/=+$/, "")}`;
}

export function verifySshHostFingerprint(expected: string, hostKey: Buffer): boolean {
  const normalizedExpected = normalizeSshHostFingerprint(expected);
  const actual = sshHostFingerprint(hostKey);
  const expectedBytes = Buffer.from(normalizedExpected, "utf8");
  const actualBytes = Buffer.from(actual, "utf8");
  return expectedBytes.length === actualBytes.length && timingSafeEqual(expectedBytes, actualBytes);
}

/** Trust on first use for older password/key profiles. An explicit verified pin
 * is stronger and always takes precedence. Never replace a remembered key. */
export function rememberHostKey(directory: string, host: string, port: number, key: Buffer): boolean {
  const name = createHash("sha256")
    .update(JSON.stringify([host.toLowerCase(), port]))
    .digest("hex");
  const file = join(directory, name);
  try {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const dir = lstatSync(directory);
    if (!dir.isDirectory() || dir.mode & 0o022 || (process.getuid && dir.uid !== process.getuid())) return false;
    try {
      writeFileSync(file, sshHostFingerprint(key) + "\n", { flag: "wx", mode: 0o600 });
      return true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") return false;
    }
    const stat = lstatSync(file);
    return (
      stat.isFile() &&
      stat.size < 128 &&
      (stat.mode & 0o022) === 0 &&
      verifySshHostFingerprint(readFileSync(file, "utf8"), key)
    );
  } catch {
    return false;
  }
}
