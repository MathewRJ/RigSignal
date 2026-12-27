#!/usr/bin/env python3
"""Reject captured host identities in JSON fixtures and dashboards deterministically.

Dashboards keep their panels and queries as JSON inside strings, so they are unpacked
first. There, any hardware or network address is rejected, and so is a query, filter,
control or legend colour that fixes an identity field (such as host.name) to a value. A
finding, in a fixture too, names the place and the kind but not the value: the log of a
public check is public as well. A key that is not one of Kibana's own words is printed as
<key>; the name of the file is printed as it is. Not seen in a dashboard:
- a name in a title, in prose, in the name of a file or stream or used as the key of an
  object, so also the legend colours of the older chart types;
- the choices of a control that has neither a field nor a query of its own;
- a drawing (Vega) with comments, a script, a comparison with a cast, a comment, triple
  quotes or a function of two arguments, and KQL with braces or a star in the field;
- an address used as a key, or written without separators, in dotted groups, with
  underscores or URL-encoded;
- a comparison on a renamed column or with the value first, a label made by CASE, and a
  name inside of MATCH, STARTS_WITH or KQL(); a legend on a column renamed twice.
"""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import uuid


IDENTITY_FIELDS = {
    tuple(field.split('.'))
    for field in (
        'host.name', 'host.hostname', 'host.id', 'host.ip', 'host.mac',
        'agent.id', 'agent.name', 'agent.ephemeral_id', 'elastic_agent.id',
        'rigsignal.session.id',
        'rigsignal.session.label', 'peer.name', 'peer.id',
    )
}
DOCUMENTATION_NETWORKS = tuple(map(ipaddress.ip_network, (
    '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32',
)))
# In a dashboard a fixed test-run label names no machine, so the session fields stay out.
# Addresses are found by their form, whatever the field is called.
DASHBOARD_FIELDS = {
    field for field in IDENTITY_FIELDS
    if field[0] != 'rigsignal' and field[-1] not in {'ip', 'mac'}
} | {
    ('client', 'name'), ('client', 'hostname'), ('host_name_normalized',),
    ('rigsignal', 'stream', 'client', 'peer', 'name'),
    ('rigsignal', 'stream', 'client', 'peer', 'id'),
}
# The words that the place of a finding may be made of.
KNOWN_WORDS = {word for field in IDENTITY_FIELDS | DASHBOARD_FIELDS for word in field} | set('''
    _source accessors aggs alias allColumns and annotations assignments attributes availableOptions
    available_options body bool breakdownByAccessor buckets charts colorMapping colorStops columns
    condition config content controlConfig controlGroupInput controls data datasourceStates description
    doc docs ecs embeddableConfig enhancements error esql esqlQuery esql_query event events explicitInput
    expression field fields filter filters fixture formBased gridData hit hits id index indexpattern
    input input_controls items json key keyword kibanaSavedObjectMeta kql kuery label labels layers
    lens links markdown match match_phrase match_phrases message meta metadata meta_data metrics must
    must_not name negate not observer options optionsJSON or overrides panels panelsJSON params
    pinnedFilters pinned_panels process query range records references resource rows rule rules
    savedVis script searchSource searchSourceJSON sections selectedOptions selected_options series
    should source spec specialAssignments state tags term terms text textBased title tooltip type url
    user value values visState visualization wildcard
'''.split())
MAC_TEXT = re.compile(
    r'(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])'
)
# One colon may stand before an address (client.ip:ADDRESS); two make it a name in C++. A
# port may stand behind an IPv4 address; one of IPv6 has brackets there.
IP_TEXT = re.compile(
    r'(?<![\w.-])(?<!::)(?:(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)'
    r'|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:]|\.\d))'
)
FIELD_TEXT = (r'(?<![\w.])(?:' + '|'.join(sorted(re.escape('.'.join(field)) for field in DASHBOARD_FIELDS))
              + r')(?:\.keyword)?(?![\w.])')
FIXED_VALUE = re.compile(
    FIELD_TEXT + r'`?[\s)]*(==|!=|:|(?:NOT\s+)?(?:IN|R?LIKE)\b)\s*'
    r'(\((?:[^()"]|"[^"]*")*\)|"[^"]*"|[^\s"()|,]+)', re.IGNORECASE,
)


def leaves(document, segments=(), display=''):
    """Keep array indices for reporting, but omit them from field matching."""
    if isinstance(document, dict):
        for key in sorted(document):
            yield from leaves(
                document[key], segments + tuple(key.split('.')),
                f'{display}.{shown(key)}' if display else shown(key),
            )
    elif isinstance(document, list):
        for index, value in enumerate(document):
            yield from leaves(value, segments, f'{display}[{index}]')
    elif segments[-2:] in IDENTITY_FIELDS or segments[-3:] in IDENTITY_FIELDS:
        yield segments, display, document if isinstance(document, str) else str(document)


def rejected_class(segments, value, allow):
    if value in allow:
        return None
    try:
        address = ipaddress.ip_address(value.split('%', 1)[0])
    except ValueError:
        pass
    else:
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        # Only loopback, unspecified and documentation addresses are safe here.
        # Link-local fe80::/10 and unique-local fc00::/7 still identify real
        # hosts, so they are rejected even though they are not globally routable.
        if address.is_loopback or address.is_unspecified or any(
            address in network for network in DOCUMENTATION_NETWORKS
        ):
            return None
        return 'IP'
    if re.fullmatch(r'[0-9A-F]{12}', value.upper().replace(':', '').replace('-', '')):
        return 'MAC'
    # UUID also accepts bare 32-hex strings; report host.id specifically first.
    if segments[-2:] == ('host', 'id') and re.fullmatch(r'[0-9a-fA-F]{32}', value):
        return 'host.id'
    try:
        uuid.UUID(value)
    except ValueError:
        return 'allowlist-only'
    return 'UUID'


def shown(key):
    """Any other key may be the name or the address of a PC and stays out of the log."""
    known = key.isdecimal() and len(key) < 3 or set(key.split('.')) <= KNOWN_WORDS
    return key if known else '<key>'


def unpack(value):
    """Decode JSON objects and arrays stored as strings, at any depth."""
    if isinstance(value, dict):
        return {key: unpack(child) for key, child in value.items()}
    if isinstance(value, list):
        return [unpack(child) for child in value]
    if isinstance(value, str) and value[:1] in ('{', '['):
        try:
            return unpack(json.loads(value))
        except json.JSONDecodeError:
            pass
    return value


def fixed_name(value, allow):
    return not (value in allow or value.lower().endswith('.example') or not value.strip('*'))


# Where a Lens chart or table keeps the id of the column that its colours belong to.
LEGEND_KEYS = ('splitAccessor', 'splitAccessors', 'breakdownByAccessor', 'primaryGroups',
               'secondaryGroups', 'groups', 'tagAccessor', 'columnId')


def nested(value, kind):
    """Yield every dict or string below a value; the type of a rule is no value of it."""
    if isinstance(value, kind):
        yield value
    for child in (
        (child for key, child in value.items() if key != 'type') if isinstance(value, dict)
        else value if isinstance(value, list) else ()
    ):
        yield from nested(child, kind)


def identity_columns(state):
    """Return the ids of the columns of a Lens chart that hold an identity field."""
    queries = ' '.join(str(node['esql']) for node in nested(state, dict) if 'esql' in node)
    depth = r'[^()]*'
    for _ in range(3):
        depth = rf'(?:[^()]|\({depth}\))*'
    found = set()
    for node in nested(state, dict):
        if 'columnId' in node and 'fieldName' in node:
            name = re.escape(node['fieldName'])
            origins = re.findall(rf'(?<![\w.`])`?{name}`?\s*=(?![=~])((?:[^(),|]|\({depth}\))*)', queries)
            origins += re.findall(rf'(\S+)\s+AS\s+`?{name}`?(?![\w.])', queries, re.IGNORECASE)
            origins = [re.split(r'\s(?:BY|WHERE)\s', origin, flags=re.IGNORECASE)[0] for origin in origins]
            if re.search(FIELD_TEXT, ' '.join([node['fieldName'], *origins])):
                found.add(node['columnId'])
        columns = node.get('columns')
        for column_id, column in columns.items() if isinstance(columns, dict) else ():
            if re.search(FIELD_TEXT, str(column.get('sourceField', ''))):
                found.add(column_id)
    return found


def dashboard_findings(value, allow, display='', identities=frozenset()):
    """Yield (place, kind) for each address or fixed identity in an unpacked dashboard."""
    if isinstance(value, dict):
        if 'datasourceStates' in value:
            identities = identity_columns(value)
        colors = value.get('colorMapping')
        if isinstance(colors, dict) and identities.intersection(nested([value.get(key) for key in LEGEND_KEYS], str)):
            rules = [[rule.get('rule'), rule.get('rules')] for rule in colors.get('assignments') or ()]
            if any(name and fixed_name(name, allow) for name in nested(rules, str)):
                yield f'{display}.colorMapping', 'fixed identity'
        field = str(value.get('fieldName', value.get('field_name', '')))
        if tuple(field.removesuffix('.keyword').split('.')) in DASHBOARD_FIELDS:
            for key in ('selectedOptions', 'selected_options'):
                if any(fixed_name(str(option), allow) for option in value.get(key) or ()):
                    yield f'{display}.{key}', 'fixed identity'
        # A control that fills a variable of ES|QL has a query in the place of a field. What the
        # query only filters on is none of its choices.
        query = str(value.get('esqlQuery', value.get('esql_query', '')))
        if re.search(FIELD_TEXT, re.sub(r'\|\s*WHERE\b[^|]*', '', query, flags=re.IGNORECASE)):
            for key in ('selectedOptions', 'selected_options', 'availableOptions', 'available_options'):
                if any(fixed_name(str(option), allow) for option in value.get(key) or ()):
                    yield f'{display}.{key}', 'fixed identity'
        # The short form of a filter: {"field": "host.name", "operator": "is", "value": "x"}
        if re.fullmatch(FIELD_TEXT, str(value.get('field', ''))) and value.get('type') != 'exists':
            if any(fixed_name(text, allow) for text in nested([value.get('value')], str)):
                yield f'{display}.value', 'fixed identity'
        for key in sorted(value):
            place = f'{display}.{shown(key)}' if display else shown(key)
            child = value[key]
            if tuple(key.removesuffix('.keyword').split('.')) in DASHBOARD_FIELDS:
                # {"match_phrase": {"host.name": "x"}}, {"host.name": {"query": "x"}}, {"terms": ...}
                options = child.get('query', child.get('value')) if isinstance(child, dict) else child
                options = options if isinstance(options, list) else [options]
                if any(isinstance(option, str) and fixed_name(option, allow) for option in options):
                    yield place, 'fixed identity'
            yield from dashboard_findings(child, allow, place, identities)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from dashboard_findings(child, allow, f'{display}[{index}]', identities)
    elif isinstance(value, str):
        for match in MAC_TEXT.finditer(value):
            octets = re.sub('[:-]', '', match[0]).lower()
            if match[0] not in allow and not octets.startswith('00005e0053'):  # RFC 7042
                yield display, 'MAC'
        for match in IP_TEXT.finditer(value):
            if rejected_class((), match[0], allow) == 'IP':
                yield display, 'IP'
        for match in FIXED_VALUE.finditer(value):
            literals = re.findall(r'"([^"]*)"', match[2])
            # Without quotes only KQL holds a value; in ES|QL it is a column or a ?parameter.
            if not literals and match[1] == ':' and display.endswith('query'):
                literals = re.findall(r'[^\s()]+', match[2])
            for literal in literals:
                if fixed_name(literal, allow):
                    yield display, 'fixed identity'


def is_dashboard(path):
    return path.parts[0] == 'dashboards' and path.suffix in {'.json', '.ndjson'}


def fixture_paths(root, direct):
    if direct:
        paths = (path.relative_to(root) for path in root.rglob('*') if path.is_file())
    else:
        tracked = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z'])
        paths = (Path(path.decode('utf-8')) for path in tracked.split(b'\0') if path)
    return sorted(
        path for path in paths
        if path.suffix in {'.json', '.ndjson'}
        and (is_dashboard(path)
             or {'fixtures', 'testdata', 'tests'}.intersection(path.parts[:-1]))
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, help='Scan a directory tree without git')
    args = parser.parse_args()
    root = args.root.resolve() if args.root is not None else Path(
        subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip()
    )
    allow = json.loads(
        Path(__file__).with_name('fixture-fingerprint-allowlist.json').read_text(encoding='utf-8')
    )['allow']
    paths = fixture_paths(root, args.root is not None)
    violations = 0
    for path in paths:
        with (root / path).open(encoding='utf-8') as source:
            documents = (
                (json.loads(line) for line in source if line.strip())
                if path.suffix == '.ndjson' else (json.load(source),)
            )
            for number, document in enumerate(documents, 1):
                if is_dashboard(path):
                    for place, category in dashboard_findings(unpack(document), allow):
                        print(f'{path.as_posix()}: object {number}, {place} ({category})')
                        violations += 1
                    continue
                for segments, display, value in leaves(document):
                    category = rejected_class(segments, value, allow)
                    if category:
                        print(f'{path.as_posix()}: {display} ({category})')
                        violations += 1
    print(f'Scanned {len(paths)} files; found {violations} violations.')
    return 1 if violations else 0


if __name__ == '__main__':
    raise SystemExit(main())
