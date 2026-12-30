/** Versioned read-only probes. Commands are templates, never arbitrary model shell input. */
export const PROBES = Object.freeze({
  'host.identity': { command: 'uname -a', description: 'Kernel/architecture and OS identity.' },
  'host.services': { command: 'systemctl --failed --no-pager', description: 'Failed service units; permission/command errors stay errors.' },
  'disk.capacity': { command: 'df -Pk', description: 'Space per mounted filesystem; no recursive scan.' },
  'disk.inodes': { command: 'df -Pi', description: 'Inodes per filesystem.' },
  'disk.open-deleted': { command: 'lsof +L1', description: 'Deleted files still held open; may require monitoring privileges.' },
  'disk.mounts': { command: 'cat /proc/mounts', description: 'Read-only flags and actual mounted devices.' },
  'memory.current': { command: 'cat /proc/meminfo', description: 'MemAvailable and swap, not cache mistaken for exhaustion.' },
  'memory.pressure': { command: 'cat /proc/pressure/memory', description: 'Memory PSI; current pressure, not a historical average.' },
  'cpu.pressure': { command: 'cat /proc/pressure/cpu', description: 'CPU PSI.' },
  'io.pressure': { command: 'cat /proc/pressure/io', description: 'I/O PSI; prefer this over heavy scans on a failing disk.' },
  'processes.hot': { command: 'ps -eo pid,ppid,user,stat,pcpu,pmem,etimes,comm --sort=-pcpu | head -n 30', description: 'Top processes without full command-line credentials.' },
  'network.sockets': { command: 'ss -s', description: 'Socket totals; not a proof of DDoS.' },
  'network.listeners': { command: 'if command -v ss >/dev/null 2>&1; then ss -tuln; else lsof -nP -iTCP -sTCP:LISTEN; lsof -nP -iUDP || test $? = 1; fi', description: 'Local listeners.' },
  'network.routes': { command: 'cat /proc/net/route', description: 'Local IPv4 routes; not external BGP evidence.' },
  'dns.resolver': { command: 'cat /etc/resolv.conf', description: 'Configured resolvers, not DNS availability.' },
  'kernel.recent': { command: "journalctl -k --since='15 minutes ago' -p warning --no-pager -n 150", description: 'Recent kernel errors, OOM and filesystem failure signals.' },
  'vector.service': { command: 'systemctl show vector.service --property=ActiveState --property=SubState --property=Result', description: 'Collector service, not delivery success.' },
  'fail2ban.service': { command: 'systemctl show fail2ban.service --property=ActiveState --property=Result', description: 'Fail2ban service state.' },
  'fail2ban.recent': { command: "journalctl -u fail2ban.service --since='15 minutes ago' --no-pager -n 150", description: 'Recent bans/errors; blocked scans alone are not an incident.' }
});

/** Dispatch every host probe through the configured DevOps MCP backend. */
export async function probe(core, stand, id) {
  const definition = PROBES[id];
  if (!definition) throw new Error('DIAGNOSTIC_NOT_REGISTERED');
  const result = await core.call('ops.run', { stand, command: definition.command, timeout_ms: 10000 }, 15000);
  return { probe: id, observedAt: Date.now(), vantage: 'stand', description: definition.description, result };
}
