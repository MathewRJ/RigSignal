"""Regression coverage for the fixture host-fingerprint gate."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCANNER = ROOT / 'scripts/check-fixture-fingerprints.py'


class FixtureFingerprintTests(unittest.TestCase):
    def scan(self, root=None):
        command = [sys.executable, str(SCANNER)]
        if root is not None:
            command.extend(['--root', str(root)])
        return subprocess.run(command, cwd=ROOT, capture_output=True, text=True)

    def test_rejected_fingerprints(self):
        cases = [
            ('ipv4', 'host.ip', '198.18.0.1', 'IP'),
            ('ipv6_zone', 'host.ip', 'fe80::1%eth0', 'IP'),
            ('ipv4_mapped', 'host.ip', '::ffff:198.18.0.1', 'IP'),
            ('ipv6_local', 'host.ip', 'fd00::1', 'IP'),
            ('mac', 'host.mac', 'AA:BB:CC:DD:EE:FF', 'MAC'),
            ('uuid', 'agent.id', '123e4567-e89b-12d3-a456-426614174000', 'UUID'),
            ('agent_ephemeral_id', 'agent.ephemeral_id', '123e4567-e89b-12d3-a456-426614174000', 'UUID'),
            ('agent_name', 'agent.name', 'some-real-box', 'allowlist-only'),
            ('host_id', 'host.id', 'abcdef0123456789abcdef0123456789', 'host.id'),
            ('hostname', 'host.name', 'some-real-box', 'allowlist-only'),
            ('peer_id', 'peer.id', 99999999999999, 'allowlist-only'),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            fixtures = Path(temporary) / 'tests'
            fixtures.mkdir()
            for name, field, value, _ in cases:
                (fixtures / f'{name}.json').write_text(json.dumps({field: value}))
            result = self.scan(temporary)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        for name, field, value, category in cases:
            with self.subTest(name=name):
                self.assertIn(f'tests/{name}.json: {field} ({category})', result.stdout)
                self.assertNotIn(str(value), result.stdout + result.stderr)
        self.assertIn('Scanned 11 files; found 11 violations.', result.stdout)

    def test_allowed_fingerprints(self):
        allow = json.loads((ROOT / 'scripts/fixture-fingerprint-allowlist.json').read_text())['allow']
        document = {'host': {
            'name': list(allow),
            'ip': ['127.0.0.1', '::1', '192.0.2.5', '2001:db8::5'],
            'mac': ['00-00-5E-00-53-01'],
        }}
        with tempfile.TemporaryDirectory() as temporary:
            fixtures = Path(temporary) / 'tests'
            fixtures.mkdir()
            (fixtures / 'allowed.json').write_text(json.dumps(document))
            result = self.scan(temporary)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, 'Scanned 1 files; found 0 violations.\n')

    def test_ndjson_paths_and_scope(self):
        document = {'hits': {'hits': [{'_source': {
            'host': {'ip': ['192.0.2.5', 'fe80::1%eth0']},
            'rigsignal.session.label': 'unlisted-session',
            'event': {'id': '123e4567-e89b-12d3-a456-426614174000'},
        }}]}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixtures = root / 'testdata'
            fixtures.mkdir()
            (fixtures / 'events.ndjson').write_text(
                '\n' + json.dumps({'host.name': 'fixture-host.example'}) + '\n\n'
                + json.dumps(document) + '\n'
            )
            (root / 'ignored.json').write_text('{"host.name": "outside-scope"}')
            (fixtures / 'ignored.txt').write_text('{"host.name": "outside-scope"}')
            result = self.scan(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('hits.hits[0]._source.host.ip[1] (IP)', result.stdout)
        self.assertIn('hits.hits[0]._source.rigsignal.session.label (allowlist-only)', result.stdout)
        self.assertIn('Scanned 1 files; found 2 violations.', result.stdout)

    def scan_dashboard(self, *states):
        """Scan one invented dashboard, packed the way Kibana exports it."""
        panels = [{'panelIndex': str(index), 'embeddableConfig': {'attributes': {'state': state}}}
                  for index, state in enumerate(states)]
        record = {'type': 'dashboard', 'id': 'invented',
                  'attributes': {'title': 'Invented', 'panelsJSON': json.dumps(panels)}}
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / 'dashboards/v0.0.0'
            bundle.mkdir(parents=True)
            (bundle / 'invented.ndjson').write_text(
                json.dumps({'type': 'tag', 'id': 'first'}) + '\n' + json.dumps(record) + '\n')
            return self.scan(temporary)

    @staticmethod
    def legend(groups, split, assignment, measure='COUNT()'):
        """The state of a Lens chart whose legend, on one column, has a fixed colour."""
        return {
            'query': {'esql': f'FROM m | STATS n = {measure} {groups}'},
            'datasourceStates': {'textBased': {'layers': {'one': {'columns': [
                {'columnId': 'y', 'fieldName': 'n'}, {'columnId': 'split', 'fieldName': split},
            ]}}}},
            'visualization': {'layers': [{'accessors': ['y'], 'splitAccessors': ['split'], 'colorMapping': {
                'assignments': [{**assignment, 'color': {'type': 'categorical', 'paletteId': 'default'}}],
                'specialAssignments': [{'rules': [{'type': 'other'}], 'color': {'type': 'loop'}}],
            }}]},
        }

    def test_dashboard_with_planted_identities_is_rejected(self):
        # Every address and name here is invented; the 02- prefix is the locally administered range.
        cases = [
            ('mac', {'query': {'esql': 'FROM logs-x | WHERE client.mac IN ("02:00:5E:10:20:30")'}}, 'MAC', '02:00:5E:10:20:30'),
            ('ipv4', {'query': {'esql': 'FROM logs-x | WHERE client.ip == "198.18.0.7"'}}, 'IP', '198.18.0.7'),
            ('ipv6', {'content': 'the router is fd00::7 here'}, 'IP', 'fd00::7'),
            ('esql_in', {'query': {'esql': 'FROM m | WHERE TO_LOWER(host.name) IN ("invented-box", "other-box") | LIMIT 1'}}, 'fixed identity', 'invented-box'),
            ('esql_equals', {'query': {'esql': 'FROM m | WHERE host.name == "invented-box"'}}, 'fixed identity', 'invented-box'),
            ('kql', {'query': {'language': 'kuery', 'query': 'host.name : invented-box'}}, 'fixed identity', 'invented-box'),
            ('filter', {'filters': [{'query': {'match_phrase': {'host.name': 'invented-box'}}}]}, 'fixed identity', 'invented-box'),
            ('filter_object', {'filters': [{'query': {'match': {'host.name': {'query': 'invented-box'}}}}]}, 'fixed identity', 'invented-box'),
            ('control', {'explicitInput': {'fieldName': 'host.name', 'selectedOptions': ['invented-box']}}, 'fixed identity', 'invented-box'),
            ('ipv4_port', {'content': 'open [the router](http://198.18.0.7:8080/admin)'}, 'IP', '198.18.0.7'),
            ('ipv6_port', {'content': 'http://[fd00::7]:8080/'}, 'IP', 'fd00::7'),
            ('ipv4_kql', {'query': {'language': 'kuery', 'query': 'client.ip:198.18.0.7'}}, 'IP', '198.18.0.7'),
            ('ipv6_kql', {'query': {'language': 'kuery', 'query': 'client.ip:fd00::7'}}, 'IP', 'fd00::7'),
            ('peer_filter', {'filters': [{'query': {'match_phrase': {'rigsignal.stream.client.peer.name': 'invented-box'}}}]}, 'fixed identity', 'invented-box'),
            ('peer_esql', {'query': {'esql': 'FROM m | WHERE rigsignal.stream.client.peer.name == "invented-box"'}}, 'fixed identity', 'invented-box'),
            ('legend', self.legend('BY Game = rigsignal.game.name, Host = TO_LOWER(host.name)', 'Host', {'rules': [{'type': 'raw', 'value': 'invented-box'}]}), 'fixed identity', 'invented-box'),
            ('legend_older', self.legend('BY host.name', 'host.name', {'rule': {'type': 'matchExactly', 'values': ['invented-box']}}), 'fixed identity', 'invented-box'),
            ('legend_joined', self.legend('BY Engine = CONCAT(TO_LOWER(host.name), " ", engine)', 'Engine', {'rules': [{'type': 'match', 'pattern': 'invented-box dec'}]}), 'fixed identity', 'invented-box'),
            ('legend_renamed', self.legend('BY host.name | RENAME host.name AS `The PC`', 'The PC', {'rules': [{'type': 'raw', 'value': 'invented-box'}]}), 'fixed identity', 'invented-box'),
            ('address_key', {'198.18.0.7': {'content': 'fd00::7'}}, 'IP', '198.18.0.7'),
            ('name_key', {'invented-box': {'content': 'fd00::7'}}, 'IP', 'invented-box'),
            ('address_key_unusual', {'0200.5e10.2030': {'content': 'fd00::7'}}, 'IP', '0200.5e10.2030'),
            ('control_esql', {'explicitInput': {'variableName': 'host', 'esqlQuery': 'FROM m | STATS BY host.name', 'selectedOptions': ['invented-box']}}, 'fixed identity', 'invented-box'),
            ('control_esql_list', {'config': {'esql_query': 'FROM m | STATS BY host.name', 'availableOptions': ['invented-box']}}, 'fixed identity', 'invented-box'),
            ('filter_short', {'filters': [{'condition': {'field': 'host.name', 'operator': 'is', 'value': 'invented-box'}}]}, 'fixed identity', 'invented-box'),
        ]
        for name, state, category, value in cases:
            with self.subTest(name=name):
                result = self.scan_dashboard({}, state)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('dashboards/v0.0.0/invented.ndjson: object 2, attributes.panelsJSON[1].', result.stdout)
                self.assertIn(f'({category})', result.stdout)
                self.assertNotIn(value, result.stdout + result.stderr)

    def test_dashboard_for_any_player_is_accepted(self):
        result = self.scan_dashboard(
            {'query': {'esql': 'FROM m | WHERE @timestamp >= ?_tstart AND host.name == ?host '
                               '| STATS n = COUNT() BY Host = TO_LOWER(host.name), data_stream.dataset | SORT Host'}},
            {'query': {'language': 'kuery', 'query': 'host.name : * and event.start > "2026-01-01T10:20:30"'}},
            {'explicitInput': {'fieldName': 'host.name', 'selectedOptions': []}},
            {'explicitInput': {'variableName': 'host', 'esqlQuery': 'FROM m | STATS BY host.name', 'selectedOptions': []}},
            {'explicitInput': {'variableName': 'game', 'esqlQuery': 'FROM m | STATS BY rigsignal.game.name', 'selectedOptions': ['Invented Game']}},
            {'filters': [{'condition': {'field': 'rigsignal.game.name', 'operator': 'is', 'value': 'Invented Game'}}]},
            {'explicitInput': {'variableName': 'game', 'esqlQuery': 'FROM m | WHERE host.name == ?pc AND host.name IS NOT NULL '
                               '| STATS BY rigsignal.game.name', 'selectedOptions': ['Invented Game']}},
            {'filters': [{'meta': {'field': 'host.name', 'type': 'exists', 'value': 'exists'}, 'query': {'exists': {'field': 'host.name'}}}]},
            {'query': {'esql': 'FROM m | WHERE host.name == "fixture-host.example" AND host.ip == "192.0.2.5" '
                               'AND host.mac == "00-00-5E-00-53-01"'}},
            {'content': 'http://192.0.2.5:8080/ at 10:20:30, client.ip:192.0.2.5, dxvk::fe::add, a::b::cafe'},
            {'filters': [{'query': {'match_phrase': {'rigsignal.stream.client.peer.name': 'fixture-peer.example'}}}]},
            # Legend colours of a game, with the PCs counted or beside it; of a PC without a value; of an invented one.
            self.legend('BY Game = rigsignal.game.name', 'Game', {'rules': [{'type': 'raw', 'value': 'Invented Game'}]}, 'COUNT_DISTINCT(host.name)'),
            self.legend('BY Host = TO_LOWER(host.name), Game = rigsignal.game.name', 'Game', {'rules': [{'type': 'raw', 'value': 'Invented Game'}]}),
            self.legend('BY Host = TO_LOWER(host.name)', 'Host', {'rules': [{'type': 'other'}]}),
            self.legend('BY Host = TO_LOWER(host.name)', 'Host', {'rules': [{'type': 'raw', 'value': 'fixture-host.example'}]}),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, 'Scanned 1 files; found 0 violations.\n')

    def test_shipped_dashboards_are_clean(self):
        with tempfile.TemporaryDirectory() as temporary:
            shutil.copytree(ROOT / 'dashboards', Path(temporary) / 'dashboards')
            result = self.scan(temporary)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn('Scanned 0 files', result.stdout)

    def test_repository_corpus_is_clean(self):
        result = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('found 0 violations.', result.stdout)


if __name__ == '__main__':
    unittest.main()
