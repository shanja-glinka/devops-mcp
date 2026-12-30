// POSIX layout keeps long device names on the same line as the mount point.
export const ROOT_DISK_COMMAND = "LC_ALL=C df -Ph / 2>/dev/null";

const quantity = /^-?\d+(?:[.,]\d+)?(?:[KMGTPEZYRQ]i?)?B?$/i;

/** Match the three size fields followed by Use% and an absolute mount point.
 * Also accepts df -hT and df -ih rows in previously saved diagnostics. */
export function filesystemUsage(output: string): Array<{ mount: string; usedPercent: number; line: string }> {
  const rows = [];
  for (const raw of output.split("\n")) {
    const line = raw.trim();
    const fields = line.split(/\s+/);
    for (let i = 4; i + 1 < fields.length; i++) {
      if (!fields[i + 1].startsWith("/") || !/^\d{1,3}%$/.test(fields[i])) continue;
      if (!fields.slice(i - 3, i).every((value) => quantity.test(value))) continue;
      rows.push({ mount: fields.slice(i + 1).join(" "), usedPercent: Number(fields[i].slice(0, -1)), line });
      break;
    }
  }
  return rows;
}

export function rootDiskUsage(output: string) {
  return filesystemUsage(output).find((row) => row.mount === "/");
}
