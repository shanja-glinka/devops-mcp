/** Target-side bounded recovery runner, shipped as an immutable script snapshot. */
export const RECOVERY_RUNNER = String.raw`"""Immutable target-side recovery snapshot; only fixed probes and reviewed action script."""
import fcntl
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time


def command(argv, timeout=5, max_bytes=131072, env=None):
    started = time.monotonic()
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(argv, stdout=output, stderr=subprocess.DEVNULL, start_new_session=True, env=env)
        try:
            process.wait(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            timed_out = True
        output.seek(0)
        data = output.read(max_bytes+1)
    return process.returncode, data[:max_bytes].decode('utf8', errors='replace'), timed_out, round((time.monotonic()-started)*1000)


def reviewed_probe(spec, contents, args=None):
    with tempfile.TemporaryDirectory(prefix='devops-recovery-probe-') as folder:
        script = os.path.join(folder, 'probe.sh')
        with open(script, 'w') as stream:
            stream.write(contents[spec['sha256']])
        return command(['bash', script] + (args or []), timeout=10)


def probe(check, contents):
    details = {}
    kind = check['kind']
    if kind == 'http':
        code, output, timed_out, duration = command(['curl', '--silent', '--write-out', '\n%{http_code}', '--max-time', '4', '--', check['url']])
        body, _, status = output.rpartition('\n')
        details['observedStatus'] = status.strip() if status.strip().isdigit() else 'unknown'
        passed = code == 0 and status.strip() == str(check['status'])
        if check.get('dependencies'):
            try:
                actual = {d['dependency']: d['status'] for d in json.loads(body)['dependencies']}
                details['dependencies'] = {k: actual.get(k, 'unknown') for k in check['dependencies']}
                passed = passed and all(actual.get(k) == v for k, v in check['dependencies'].items())
            except (ValueError, KeyError, TypeError):
                passed = False
    elif kind == 'redis':
        argv = ['redis-cli', '-h', check['host'], '-p', str(check['port']), 'PING']
        if check.get('envFiles'):
            # Approved deployment env source semantics; password stays in child env.
            script = 'set -e; REDIS_HOST="$3"; REDIS_PORT="$4"; REDIS_PASSWORD=""; set -a; source "$1"; source "$2"; set +a; export REDISCLI_AUTH="$REDIS_PASSWORD"; exec redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" PING'
            argv = ['bash', '-c', script, 'redis-probe'] + check['envFiles'] + [check['host'], str(check['port'])]
        code, output, timed_out, duration = command(argv)
        passed = code == 0 and output.strip() == 'PONG'
    elif kind == 'runbook':
        code, _, timed_out, duration = reviewed_probe(check, contents)
        passed = code == 0
    else:
        # PM2 reads only the already running daemon: missing daemon is a failure,
        # never permission to spawn another user's daemon.
        home = check['pm2Home']
        if not os.path.isfile(os.path.join(home, 'pm2.pid')):
            return {'id': check['id'], 'passed': False, 'reason': 'pm2_daemon_missing'}
        user = check['user']
        try:
            with open(os.path.join(home, 'pm2.pid')) as daemon_file:
                daemon_pid = int(daemon_file.read().strip())
            if daemon_pid < 1:
                raise ValueError('invalid daemon PID')
            daemon_code, daemon_owner, daemon_timeout, _ = command(['ps', '-o', 'user=', '-p', str(daemon_pid)])
            if daemon_code != 0 or daemon_timeout or daemon_owner.strip() != user:
                raise ValueError('daemon not owned/running')
        except (ValueError, OSError):
            return {'id': check['id'], 'passed': False, 'reason': 'pm2_daemon_not_running_as_owner'}
        argv = ['sudo', '-n', '-H', '-u', user, 'env', 'PM2_HOME='+home, 'HOME='+check['home'], 'USER='+user, 'LOGNAME='+user, 'COREPACK_HOME='+check['home']+'/.cache/node/corepack', 'pm2', 'jlist']
        code, output, timed_out, duration = command(argv, max_bytes=4194304)
        passed = False
        try:
            matches = [p for p in json.loads(output) if p['name'] == check['process']]
            if len(matches) == 1:
                process = matches[0]
                env = process['pm2_env']
                owner_code, owner, owner_timeout, _ = command(['ps', '-o', 'user=', '-p', str(process['pid'])])
                passed = (code == 0 and process['pid'] > 0 and env['username'] == user and env['pm_cwd'] == check['cwd'] and env['status'] == 'online' and owner_code == 0 and owner.strip() == user and not owner_timeout)
        except (ValueError, KeyError, TypeError):
            pass
    return {'id': check['id'], 'passed': passed and not timed_out, 'timedOut': timed_out, 'durationMs': duration, 'code': code, **details}


def checks(items, contents):
    return [probe(item, contents) for item in items]


def inspect_deferred(procedure, contents):
    state = procedure['stateDir']
    if not os.path.isdir(state):
        return None
    if os.path.islink(state):
        raise ValueError('state_dir_symlink')
    key = hashlib.sha256((procedure['stand']+'\0'+procedure['resource']).encode()).hexdigest()
    with open(os.path.join(state, key+'.lock'), 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {'status': 'BLOCKED', 'ok': False, 'changed': False, 'reason': 'resource_busy'}
        if not os.path.isfile(os.path.join(state, 'ledger.sqlite')):
            return None
        ledger = sqlite3.connect(os.path.join(state, 'ledger.sqlite'))
        attempt = ledger.execute('SELECT incident, started, status, evidence FROM attempts WHERE resource=? AND procedure=? ORDER BY started DESC LIMIT 1', (key, procedure['id'])).fetchone()
        if not attempt:
            return None
        incident, started, previous, evidence = attempt
        if previous != 'STARTED':
            observations = checks(procedure['prechecks'], contents)
            return {'status': 'INSPECTED', 'ok': all(c['passed'] for c in observations), 'changed': False, 'checks': observations, 'lastAttempt': {'status': previous, 'incidentId': incident}, 'reason': 'fresh_prechecks_with_historical_attempt'}
        original = json.loads(evidence)
        if original.get('completionProofSha256') != procedure['completion']['sha256'] or original.get('actionSha256') != procedure['action']['sha256']:
            return {'status': 'STARTED', 'ok': False, 'changed': False, 'incidentId': incident, 'reason': 'reviewed_procedure_changed_requires_reconciliation'}
        observations = []
        status = 'STARTED'
        for sample in range(procedure['postcheckSamples']):
            if sample:
                time.sleep(procedure['postcheckIntervalSeconds'])
            code, _, timed_out, duration = reviewed_probe(procedure['completion'], contents, [str(started), incident])
            observations.append({'code': code, 'timedOut': timed_out, 'durationMs': duration})
            if timed_out or code not in (0, 10, 20):
                return {'status': 'STARTED', 'ok': False, 'changed': False, 'incidentId': incident, 'reason': 'completion_probe_unavailable', 'completionChecks': observations}
            if code == 20:
                status = 'FAILED'
                break
            if code == 10:
                break
        else:
            status = 'SUCCEEDED'
        result = {'status': status, 'ok': status == 'SUCCEEDED', 'changed': False, 'incidentId': incident, 'completionChecks': observations}
        if status != 'STARTED':
            ledger.execute('UPDATE attempts SET status=?, evidence=? WHERE resource=? AND incident=? AND status=?', (status, json.dumps(result), key, incident, 'STARTED'))
            ledger.commit()
        return result


def run(payload):
    procedure = payload['procedure']
    contents = payload.get('probeContents', {})
    if payload['mode'] == 'inspect':
        if procedure.get('completion'):
            deferred = inspect_deferred(procedure, contents)
            if deferred is not None:
                return deferred
        observations = checks(procedure['prechecks'], contents)
        return {'status': 'INSPECTED', 'ok': all(c['passed'] for c in observations), 'changed': False, 'checks': observations}
    state = procedure['stateDir']
    os.makedirs(state, mode=0o700, exist_ok=True)
    if os.path.islink(state):
        raise ValueError('state_dir_symlink')
    key = hashlib.sha256((procedure['stand']+'\0'+procedure['resource']).encode()).hexdigest()
    with open(os.path.join(state, key+'.lock'), 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {'status': 'BLOCKED', 'ok': False, 'changed': False, 'reason': 'resource_busy'}
        ledger = sqlite3.connect(os.path.join(state, 'ledger.sqlite'))
        ledger.execute('CREATE TABLE IF NOT EXISTS attempts(resource TEXT, incident TEXT, procedure TEXT, started REAL, status TEXT, evidence TEXT, PRIMARY KEY(resource, incident))')
        previous = ledger.execute('SELECT status FROM attempts WHERE resource=? AND incident=?', (key, payload['incidentId'])).fetchone()
        if previous:
            return {'status': previous[0], 'ok': False, 'changed': False, 'reason': 'incident_already_attempted'}
        if ledger.execute("SELECT 1 FROM attempts WHERE resource=? AND status IN ('RUNNING','UNKNOWN','STARTED')", (key,)).fetchone():
            return {'status': 'BLOCKED', 'ok': False, 'changed': False, 'reason': 'unknown_requires_operator_reconciliation'}
        now = time.time()
        recent = ledger.execute('SELECT started FROM attempts WHERE resource=? ORDER BY started DESC', (key,)).fetchall()
        if recent and now-recent[0][0] < procedure['cooldownSeconds']:
            return {'status': 'BLOCKED', 'ok': False, 'changed': False, 'reason': 'cooldown'}
        if sum(now-r[0] < 86400 for r in recent) >= procedure['maxAttemptsPerDay']:
            return {'status': 'BLOCKED', 'ok': False, 'changed': False, 'reason': 'daily_budget'}
        pre = checks(procedure['prechecks'], contents)
        if not all(c['passed'] for c in pre):
            return {'status': 'BLOCKED', 'ok': False, 'changed': False, 'reason': 'prechecks_failed', 'checks': pre}
        ledger.execute('INSERT INTO attempts VALUES(?,?,?,?,?,?)', (key, payload['incidentId'], procedure['id'], now, 'RUNNING', json.dumps(pre)))
        ledger.commit()  # budget is durable before starting action, including crashes
        with tempfile.TemporaryDirectory(prefix='devops-recovery-action-') as folder:
            script = os.path.join(folder, 'action.sh')
            with open(script, 'w') as stream:
                stream.write(payload['actionContent'])
            action_env = None
            if procedure.get('completion'):
                action_env = dict(os.environ, DEVOPS_RECOVERY_ATTEMPT_STARTED_AT=str(now), DEVOPS_RECOVERY_INCIDENT_ID=payload['incidentId'])
            code, _, timed_out, duration = command(['bash', script]+procedure['action'].get('args', []), procedure['actionTimeoutSeconds'], env=action_env)
        post = []
        if not timed_out:
            time.sleep(procedure.get('settleSeconds', 0))
            for sample in range(procedure['postcheckSamples']):
                if sample:
                    time.sleep(procedure['postcheckIntervalSeconds'])
                post.append(checks(procedure['postchecks'], contents))
        status = 'UNKNOWN' if timed_out else 'SUCCEEDED' if code == 0 and all(c['passed'] for s in post for c in s) else 'FAILED'
        if status == 'SUCCEEDED' and procedure.get('completion'):
            status = 'STARTED'
        elif procedure.get('completion'):
            # A deferred launcher can fail after starting the remote job.
            # Without an exact launch acknowledgement, never authorize a retry.
            status = 'UNKNOWN'
        result = {'status': status, 'ok': status == 'SUCCEEDED', 'changed': True, 'prechecks': pre, 'postchecks': post, 'action': {'code': code, 'timedOut': timed_out, 'durationMs': duration}}
        if procedure.get('completion'):
            result.update({'completionProofSha256': procedure['completion']['sha256'], 'actionSha256': procedure['action']['sha256']})
        ledger.execute('UPDATE attempts SET status=?, evidence=? WHERE resource=? AND incident=?', (status, json.dumps(result), key, payload['incidentId']))
        ledger.commit()
        return result


if __name__ == '__main__':
    payload = {}
    try:
        payload = json.load(sys.stdin)
        print(json.dumps(run(payload)))
    except Exception as error:
        # Never print command text, credentials or subprocess output.
        print(json.dumps({'status': 'UNKNOWN', 'ok': False, 'changed': payload.get('mode') == 'execute', 'reason': type(error).__name__}))
        sys.exit(1)
`;
