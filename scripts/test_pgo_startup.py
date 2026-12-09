"""Exercise PGO startup recovery without Docker or network access."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("start-pgo-server.sh").resolve()
MOCK = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
root = pathlib.Path(os.environ['MOCK_ROOT'])
state_file = root / 'state.json'
s = json.loads(state_file.read_text()) if state_file.exists() else {'up': 0, 'probe': 0, 'inspect': 0}
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
scenario = os.environ['SCENARIO']
with (root / 'commands.jsonl').open('a') as log:
    log.write(json.dumps([name, *args]) + '\n')
rc = 0
if name == 'docker':
    if args[0] == 'inspect':
        if args[2] == '{{.State.Status}}':
            s['inspect'] += 1
            exited = scenario == 'dead' or (scenario == 'recover' and s['up'] == 1) or (scenario == 'wrong-body' and s['inspect'] > 1)
            print('exited' if exited else 'running')
        else:
            print('diagnostic container state')
    elif 'pull' in args:
        rc = int(scenario == 'pull-failure')
    elif 'run' in args:
        rc = int(scenario == 'bad-config')
    elif 'up' in args:
        s['up'] += 1
        s['inspect'] = 0
    elif 'ps' in args:
        if '--quiet' in args:
            if s['up']:
                print('pgo-container')
        else:
            print('diagnostic compose state')
    elif 'logs' in args:
        print('diagnostic nginx logs')
elif name == 'curl':
    s['probe'] += 1
    assert '--noproxy' in args and '--max-time' in args and '--connect-timeout' in args
    if scenario == 'delayed' and s['probe'] == 1:
        print('connection refused', file=sys.stderr)
        rc = 7
    else:
        print('unrelated server' if scenario == 'wrong-body' else 'hello, world!')
elif name == 'ss':
    print('diagnostic listening ports')
state_file.write_text(json.dumps(s))
sys.exit(rc)
'''


class StartupTests(unittest.TestCase):
    def run_case(self, scenario):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for command in ["docker", "curl", "sleep", "ss"]:
                mock = root / command
                mock.write_text(MOCK)
                mock.chmod(0o755)
            env = dict(os.environ, MOCK_ROOT=tmp, SCENARIO=scenario,
                       PGO_LOG_DIR=str(root / "logs"),
                       PATH=tmp + os.pathsep + os.environ["PATH"])
            result = subprocess.run(["bash", str(SCRIPT)], env=env, text=True,
                                    capture_output=True, timeout=10)
            state = json.loads((root / "state.json").read_text())
            commands = [json.loads(line) for line in (root / "commands.jsonl").read_text().splitlines()]
            logs = {str(p.relative_to(root / "logs")): p.read_text()
                    for p in (root / "logs").rglob("*") if p.is_file()}
            return result, state, commands, logs

    def test_healthy_server_checks_http_and_https_without_retry(self):
        result, state, commands, _ = self.run_case("healthy")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(state["up"], 1)
        self.assertEqual([cmd[-1] for cmd in commands if cmd[0] == "curl"],
                         ["http://127.0.0.1/", "https://127.0.0.1/"])

    def test_slow_start_retries_probe_without_recreating_server(self):
        result, state, _, _ = self.run_case("delayed")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(state["up"], 1)
        self.assertEqual(state["probe"], 3)

    def test_stopped_server_is_recreated_once_with_first_attempt_evidence(self):
        result, state, _, logs = self.run_case("recover")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(state["up"], 2)
        self.assertIn("diagnostic nginx logs", logs["attempt-1/diagnostics.log"])
        self.assertIn("diagnostic container state", logs["attempt-1/diagnostics.log"])
        self.assertIn("diagnostic listening ports", logs["attempt-1/diagnostics.log"])

    def test_persistent_failure_stops_after_two_attempts(self):
        result, state, _, logs = self.run_case("dead")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(state["up"], 2)
        self.assertIn("attempt-2/diagnostics.log", logs)

    def test_unrelated_successful_response_is_not_ready(self):
        result, state, _, _ = self.run_case("wrong-body")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(state["up"], 2)

    def test_pull_and_configuration_errors_are_not_retried(self):
        for scenario in ["pull-failure", "bad-config"]:
            with self.subTest(scenario=scenario):
                result, state, commands, _ = self.run_case(scenario)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(state["up"], 0)
                self.assertEqual(sum("pull" in cmd for cmd in commands), 1)


if __name__ == "__main__":
    unittest.main()
