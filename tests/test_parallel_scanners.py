"""Deterministic orchestration checks; no scanner executables are required."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

from git_security_gate import core, dependencies, reporting, scanners
from git_security_gate.core import Finding, GateError


TIMEOUT = 3
NAMES = ('gitleaks', 'semgrep', 'trivy')


class ParallelScannerTests(unittest.TestCase):
    def scan_with(self, worker, extra_checkers=()):
        """Keep real snapshot lifetime and replace only repository/scanner IO."""
        def export(repo, sha, snapshot):
            (snapshot / 'app.py').write_text('print(value)\n', encoding='utf-8')

        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(core, 'resolve_revision', return_value='a' * 40))
            stack.enter_context(patch.object(core, 'git', return_value=b'false'))
            stack.enter_context(patch.object(core, 'materialize', side_effect=export))
            stack.enter_context(patch.object(scanners, 'scan_gitleaks',
                side_effect=lambda repo, sha, snapshot, temp, policy, executable:
                    worker('gitleaks', snapshot, temp)))
            stack.enter_context(patch.object(scanners, 'scan_semgrep',
                side_effect=lambda snapshot, temp, policy, executable:
                    worker('semgrep', snapshot, temp)))
            stack.enter_context(patch.object(dependencies, 'scan_dependencies',
                side_effect=lambda snapshot, temp, policy, executable:
                    worker('trivy', snapshot, temp)))
            stack.enter_context(patch.object(reporting, 'attach_context',
                side_effect=lambda findings, *args, **kwargs: findings))
            return core.scan_revision(Path.cwd(), 'HEAD', extra_checkers=extra_checkers)

    @staticmethod
    def finding(name):
        return Finding(name, name + '-rule', 'high', 'app.py', 1, 'Safe summary')

    @staticmethod
    def output(name):
        if name == 'trivy':
            return [ParallelScannerTests.finding(name)], {'status': 'complete', 'packages_scanned': 1}
        return [ParallelScannerTests.finding(name)], [name + '-skip']

    def test_all_three_overlap_with_shared_snapshot_and_private_writable_directories(self):
        started = threading.Barrier(3, timeout=TIMEOUT)
        observations = {}
        lock = threading.Lock()

        def worker(name, snapshot, temp):
            with lock:
                observations[name] = (snapshot, temp)
            # This cannot pass if adapters are called one at a time or only two
            # workers exist. A barrier timeout makes either regression bounded.
            started.wait()
            (temp / 'report.json').write_text(name, encoding='utf-8')
            return self.output(name)

        result = self.scan_with(worker)
        self.assertEqual(result.errors, [])
        self.assertEqual(set(observations), set(NAMES))
        snapshots = {snapshot for snapshot, temp in observations.values()}
        self.assertEqual(len(snapshots), 1)
        snapshot = snapshots.pop()
        self.assertEqual({temp for _, temp in observations.values()},
                         {snapshot.parent / name for name in NAMES})
        self.assertEqual(result.skipped, ['gitleaks: gitleaks-skip', 'semgrep: semgrep-skip'])
        self.assertEqual({finding.scanner for finding in result.findings}, set(NAMES))
        self.assertFalse(snapshot.parent.exists())

    def test_reverse_completion_preserves_error_order_and_extensions_run_after_join(self):
        started = threading.Barrier(3, timeout=TIMEOUT)
        done = {name: threading.Event() for name in NAMES}
        completion_order = []
        extensions = []

        def worker(name, snapshot, temp):
            started.wait()
            previous = {'gitleaks': 'semgrep', 'semgrep': 'trivy'}.get(name)
            if previous and not done[previous].wait(TIMEOUT):
                raise RuntimeError('test synchronization failed')
            completion_order.append(name)
            done[name].set()
            raise GateError(name + ' unavailable')

        def first_extension(snapshot, policy):
            extensions.append(('first', all(event.is_set() for event in done.values())))
            return [self.finding('extension')]

        def second_extension(snapshot, policy):
            extensions.append(('second', len(extensions) == 1))
            return []

        result = self.scan_with(worker, (first_extension, second_extension))
        self.assertEqual(completion_order, ['trivy', 'semgrep', 'gitleaks'])
        self.assertEqual(result.errors, [name + ': ' + name + ' unavailable' for name in NAMES])
        self.assertEqual(extensions, [('first', True), ('second', True)])
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.dependencies['status'], 'error')
        self.assertEqual([finding.scanner for finding in result.findings], ['extension'])

    def test_reverse_completion_preserves_report_aggregation_order(self):
        started = threading.Barrier(3, timeout=TIMEOUT)
        done = {name: threading.Event() for name in NAMES}
        completion_order = []
        aggregation_order = []

        def worker(name, snapshot, temp):
            started.wait()
            previous = {'gitleaks': 'semgrep', 'semgrep': 'trivy'}.get(name)
            if previous and not done[previous].wait(TIMEOUT):
                raise RuntimeError('test synchronization failed')
            completion_order.append(name)
            done[name].set()
            # Observe iteration at aggregation time, before final finding sort.
            def findings():
                aggregation_order.append(name)
                yield self.finding(name)
            return findings(), ({'status': 'complete'} if name == 'trivy' else [name + '-skip'])

        result = self.scan_with(worker)
        self.assertEqual(result.errors, [])
        self.assertEqual(completion_order, ['trivy', 'semgrep', 'gitleaks'])
        self.assertEqual(aggregation_order, list(NAMES))
        self.assertEqual(result.skipped, ['gitleaks: gitleaks-skip', 'semgrep: semgrep-skip'])
        self.assertEqual(result.dependencies, {'status': 'complete'})

    def test_unexpected_failure_is_sanitized_and_snapshot_lives_until_other_workers_finish(self):
        all_started = threading.Barrier(4, timeout=TIMEOUT)
        release_failure = threading.Event()
        failure_raised = threading.Event()
        release_others = threading.Event()
        observations = {}
        finished = []
        secret = 'private-token-never-include-in-errors'

        def worker(name, snapshot, temp):
            observations[name] = (snapshot, temp)
            all_started.wait()
            if name == 'gitleaks':
                if not release_failure.wait(TIMEOUT):
                    raise RuntimeError('test synchronization failed')
                failure_raised.set()
                raise RuntimeError(secret)
            if not release_others.wait(TIMEOUT):
                raise RuntimeError('test synchronization failed')
            # Exercise files after a sibling fails and before cleanup is safe.
            source = (snapshot / 'app.py').read_text(encoding='utf-8')
            (temp / 'report.json').write_text(source, encoding='utf-8')
            finished.append(name)
            return self.output(name)

        with ThreadPoolExecutor(max_workers=1) as caller:
            future = caller.submit(self.scan_with, worker)
            try:
                all_started.wait()
                snapshot = observations['gitleaks'][0]
                release_failure.set()
                self.assertTrue(failure_raised.wait(TIMEOUT))
                self.assertTrue(snapshot.exists())
                self.assertFalse(future.done())
            finally:
                release_failure.set()
                release_others.set()
            result = future.result(timeout=TIMEOUT)

        self.assertCountEqual(finished, ['semgrep', 'trivy'])
        self.assertFalse(snapshot.parent.exists())
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(len(result.errors), 1)
        self.assertTrue(result.errors[0].startswith('gitleaks:'))
        self.assertIn('failed', result.errors[0].lower())
        self.assertNotIn(secret, json.dumps(result.as_dict()))
        self.assertEqual({finding.scanner for finding in result.findings}, {'semgrep', 'trivy'})
        self.assertEqual(result.dependencies['status'], 'complete')


if __name__ == '__main__':
    unittest.main()
