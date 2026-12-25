"""Offline review of rendered Terraform and collector-supplied IAM evidence."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import time
from pathlib import Path
import ast

ROLES = ('coordinator', 'worker', 'inference')
DECRYPT = {'cloudkms.cryptoKeyVersions.useToDecrypt',
           'cloudkms.cryptoKeyVersions.useToDecryptViaDelegation'}
FILES = {'resources.json', 'policies.json', 'roles.json', 'providers.json',
         'groups.json', 'restrictions.json', 'authorities.json'}
LIMIT = 32 * 1024 * 1024


class Report:
    def __init__(self):
        self.findings = []
        self.evidence = {}

    def add(self, rule, status, resource, source, explanation):
        # IDs may be resource names but never echo expressions, tokens or raw export content.
        safe = re.fullmatch(r'[A-Za-z0-9_./:@\[\]"=-]{1,512}', str(resource))
        self.findings.append(dict(rule_id=rule, status=status,
                                  resource=str(resource) if safe else 'resource',
                                  evidence_source=source, explanation=explanation))

    @property
    def code(self):
        statuses = {item['status'] for item in self.findings}
        if 'internal_error' in statuses:
            return 10
        for status, code in [('unauthenticated', 3), ('violation', 4), ('incomplete', 5)]:
            if status in statuses:
                return code
        return 0


def decode(raw):
    from .trust_bundle import strict_json
    return strict_json(raw, max_bytes=LIMIT)


def read(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('invalid_file')
    with path.open('rb') as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError('file_limit')
    return raw


def effective_iam(resources, policies, roles, targets, allowed, report):
    approved_scopes = set(targets)
    for target in targets:
        current, visited, observed = target, set(), False
        while current:
            if current in visited or current not in resources:
                report.add('ancestry', 'incomplete', target, 'resources', 'Unresolved resource ancestry.')
                break
            visited.add(current)
            resource = resources[current]
            parent = resource['parent']
            if not parent and resource['kind'] != 'organization':
                report.add('ancestry', 'incomplete', target, 'resources', 'Organization ancestor missing.')
            current_policy = policies.get(current, {})
            if type(current_policy.get('version')) is not int or current_policy.get('version') not in (1, 3) or not isinstance(current_policy.get('bindings'), list):
                report.add('iam_policy_missing', 'incomplete', current, 'policies', 'Policy or version missing.')
            for binding in current_policy.get('bindings', []):
                role = binding['role']
                permissions = roles.get(role)
                if set(binding) - {'role', 'members', 'condition'}:
                    report.add('binding_schema', 'incomplete', current, 'policies', 'Unknown binding constraints.')
                if role in ('roles/owner', 'roles/editor', 'roles/viewer'):
                    report.add('basic_role', 'violation', current, 'policies', 'Broad basic role on protected ancestry.')
                if not isinstance(permissions, list) or not all(isinstance(p, str) for p in permissions):
                    report.add('role_permissions', 'incomplete', current, 'roles', 'Role definition unavailable.')
                    continue
                if role in ('roles/owner', 'roles/editor', 'roles/viewer'):
                    report.findings[-1]['permissions'] = sorted(p for p in permissions if re.fullmatch(r'[a-zA-Z0-9.]+', p))
                if any('*' in p for p in permissions):
                    report.add('role_permissions', 'incomplete', current, 'roles', 'Unexpanded permission wildcard.')
                members = binding['members']
                if not isinstance(members, list) or not all(isinstance(m, str) and m for m in members):
                    raise ValueError('members')
                if 'condition' in binding:
                    report.add('condition', 'incomplete', current, 'policies', 'Conditional grant requires evaluation.')
                    continue
                for member in members:
                    if DECRYPT.intersection(permissions):
                        if member != allowed:
                            report.add('unexpected_decrypt_grant', 'violation', current, 'policies',
                                       'Allow policy grants a non-approved principal decryption authority.')
                            report.findings[-1]['principal'] = member if re.fullmatch(r'[A-Za-z0-9_.:/@*=-]{1,512}', member) else 'principal'
                            report.findings[-1]['permissions'] = sorted(DECRYPT.intersection(permissions))
                        elif current not in approved_scopes:
                            report.add('excessive_decrypt_scope', 'violation', current, 'policies',
                                       'Coordinator decrypt grant extends beyond the approved state key and tenant ring.')
                        elif 'cloudkms.cryptoKeyVersions.useToDecrypt' in permissions:
                            observed = True
                    if any(p.endswith(('.setIamPolicy', '.update', '.create', '.actAs',
                                       '.getAccessToken', '.signJwt', '.signBlob', '.implicitDelegation'))
                           for p in permissions):
                        report.add('can_change_policy', 'observed', member, 'policies',
                                   'Policy, resource modification or delegation authority in ancestry.')
            current = parent
        if not observed:
            report.add('approved_decrypt_grant', 'incomplete', target, 'policies',
                       'Expected unconditional coordinator grant was not established.')


def inventory(directory, payload, now, max_age, report, manifest_pin=None):
    raw_manifest = read(directory / 'manifest.json')
    digest = hashlib.sha256(raw_manifest).hexdigest()
    report.evidence['inventory_sha256'] = digest
    if manifest_pin is not None and digest != manifest_pin:
        report.add('manifest_digest', 'unauthenticated', 'manifest', 'inventory', 'External manifest pin mismatch.')
        return
    manifest = decode(raw_manifest)
    if manifest['schema_version'] != 'threadline-iam-inventory-v1':
        raise ValueError('manifest_version')
    captured = manifest['captured_at']
    if type(captured) is not int or not 0 <= now - captured <= max_age:
        report.add('inventory_age', 'incomplete', 'manifest', 'inventory', 'Capture outside permitted interval.')
    if (not isinstance(manifest.get('collector'), str) or not manifest['collector'].strip()
            or manifest.get('collection_failures') != []):
        report.add('collection_scope', 'incomplete', 'manifest', 'inventory', 'Collector or collection coverage incomplete.')
    files = manifest['files']
    if not isinstance(files, dict) or len(files) > 32:
        raise ValueError('manifest_files')
    exports = {}
    total = 0
    for name, digest in files.items():
        if not re.fullmatch(r'[a-z0-9_-]+\.json', name) or name == 'manifest.json':
            raise ValueError('invalid_file_name')
        raw = read(directory / name)
        total += len(raw)
        if total > LIMIT * 2:
            raise ValueError('inventory_limit')
        if hashlib.sha256(raw).hexdigest() != digest:
            report.add('inventory_digest', 'unauthenticated', name, 'manifest', 'Export digest mismatch.')
            return
        exports[name] = raw
    if FILES - files.keys():
        report.add('inventory_coverage', 'incomplete', 'manifest', 'inventory', 'Required exports missing.')
    data = {name[:-5]: decode(raw) for name, raw in exports.items()}
    scope = manifest['scope']
    resources = data.get('resources', {})
    if not isinstance(resources, dict):
        report.add('resource_graph', 'incomplete', 'resources', 'resources', 'Resource graph unavailable.')
        resources = {}
    if not all(isinstance(scope.get(k), str) and scope[k] for k in ('pool', 'state_key', 'tenant_ring')):
        report.add('collection_scope', 'incomplete', 'manifest', 'inventory', 'Required scope IDs missing.')
        return
    if set(manifest) - {'schema_version', 'captured_at', 'collector', 'collection_failures',
                        'files', 'scope', 'coverage', 'provider_validation'}:
        report.add('inventory_schema', 'incomplete', 'manifest', 'inventory', 'Unsupported manifest fields.')
    if any(not isinstance(data.get(k), dict) for k in ('providers', 'roles', 'policies', 'groups', 'restrictions')):
        report.add('export_schema', 'incomplete', 'inventory', 'inventory', 'Export object missing or mistyped.')
    if not isinstance(data.get('authorities'), list):
        report.add('export_schema', 'incomplete', 'authorities', 'inventory', 'Authority export unavailable.')
    expected = {'organization': 'organization', 'foundation_project': 'project', 'hosted_project': 'project',
                'pool': 'pool', 'state_key': 'key', 'tenant_ring': 'ring'}
    for field, kind in expected.items():
        if resources.get(scope.get(field), {}).get('kind') != kind:
            report.add('inventory_coverage', 'incomplete', field, 'resources', 'Required resource missing.')
    pool = scope['pool']
    if not re.fullmatch(r'projects/[1-9][0-9]*/locations/global/workloadIdentityPools/[a-z0-9-]+', pool):
        report.add('pool_name', 'violation', 'pool', 'resources', 'Invalid full workload pool resource name.')
    check_providers(data.get('providers', {}), payload, pool, report, 'providers')
    if resources.get(pool, {}).get('disabled') is not False:
        report.add('pool_state', 'incomplete', pool, 'resources', 'Enabled workload pool was not established.')
    principal = digest_principal(pool, payload)
    targets = [scope['state_key'], scope['tenant_ring']]
    targets += [k for k, v in resources.items() if v['kind'] == 'key' and v['parent'] == scope['tenant_ring']]
    effective_iam(resources, data.get('policies', {}), data.get('roles', {}), targets, principal, report)
    report.add('tenant_ring', 'observed', scope['tenant_ring'], 'resources',
               'Ring grants extend to present and future tenant keys.')
    for res, doc in data.get('policies', {}).items():
        if set(doc) - {'version', 'etag', 'bindings'}:
            report.add('iam_policy_schema', 'incomplete', res, 'policies', 'Unsupported policy fields.')
        for b in doc.get('bindings', []):
            permissions = data.get('roles', {}).get(b.get('role'))
            if not isinstance(permissions, list):
                report.add('role_permissions', 'incomplete', res, 'roles', 'Missing role definition.')
                continue
            for perm in permissions:
                if perm.endswith(('.setIamPolicy', '.update', '.actAs', '.getAccessToken', '.signJwt', '.signBlob',
                                  '.implicitDelegation', '.create', '.setMetadata', '.updateAccessConfig')):
                    for m in b['members']:
                        report.add('can_change_policy', 'observed', m, 'policies',
                                   'Export contains policy, credential or deployment modification authority.')
                    if perm.endswith(('.actAs', '.getAccessToken', '.signJwt', '.signBlob', '.implicitDelegation')) or perm.startswith('iam.serviceAccountKeys.'):
                        report.add('delegation_path', 'incomplete', res, 'policies',
                                   'Delegation or service-account key authority requires chain evaluation.')
    for authority in data.get('authorities', []):
        report.add('can_change_policy', 'observed', authority, 'authorities', 'Collector identified policy-changing authority.')
    if data.get('groups') or data.get('restrictions'):
        report.add('effective_restrictions', 'incomplete', 'inventory', 'inventory',
                   'Group expansion and effective restriction evaluation require additional review.')
    coverage = manifest.get('coverage', {})
    declarations = {'ancestors', 'both_projects', 'all_pool_providers', 'all_ring_keys',
                    'allow_and_deny', 'role_permissions', 'delegation_and_keys',
                    'groups_and_principal_sets', 'boundary_policies', 'policy_changers'}
    if set(coverage) != declarations or any(v is not True for v in coverage.values()):
        report.add('effective_access_coverage', 'incomplete', 'inventory', 'inventory',
                   'Required collection coverage declarations missing.')
    foundation = scope.get('foundation_project', '')
    hosted = scope.get('hosted_project', '')
    ring = scope['tenant_ring']
    state = scope['state_key']
    location_pattern = r'/locations/[a-z][a-z0-9-]*/keyRings/'
    def belongs(name, project, suffix):
        project_id = resources.get(project, {}).get('project_id')
        aliases = [x for x in (project, 'projects/' + project_id if isinstance(project_id, str) else None) if x]
        return any(re.fullmatch(re.escape(alias) + location_pattern + re.escape(suffix), name) for alias in aliases)
    if (not re.fullmatch(r'organizations/[1-9][0-9]*', scope.get('organization', '')) or
            not re.fullmatch(r'projects/[1-9][0-9]*', hosted) or
            not belongs(state, foundation, 'threadline/cryptoKeys/state') or
            not belongs(ring, hosted, 'threadline-tenants') or
            resources.get(foundation, {}).get('project_id') != payload['policy']['project_id'] or
            not re.fullmatch(r'projects/[1-9][0-9]*', foundation) or not pool.startswith(foundation + '/') or
            resources.get(pool, {}).get('parent') != foundation or resources.get(ring, {}).get('parent') != hosted or
            not ring.endswith('/keyRings/threadline-tenants') or not state.endswith('/keyRings/threadline/cryptoKeys/state') or
            resources.get(state, {}).get('parent') != state.rsplit('/cryptoKeys/', 1)[0] or
            resources.get(resources.get(state, {}).get('parent'), {}).get('parent') != foundation):
        report.add('deployment_scope', 'incomplete', 'resources', 'inventory', 'Resource identity or containment unresolved.')
    for start in [pool, *targets]:
        node = start
        path = set()
        while node in resources and node not in path:
            path.add(node)
            node = resources[node]['parent']
        if node is not None or scope.get('organization') not in path:
            report.add('organization_scope', 'incomplete', start, 'resources', 'Ancestry does not reach declared organization.')
    expected_parents = {'project': {'folder', 'organization'}, 'folder': {'folder', 'organization'},
                        'ring': {'project'}, 'pool': {'project'}, 'key': {'ring'}}
    for key, value in resources.items():
        kind, parent = value.get('kind'), value.get('parent')
        if kind in expected_parents and resources.get(parent, {}).get('kind') not in expected_parents[kind]:
            report.add('resource_ancestry', 'incomplete', key, 'resources', 'Unexpected parent resource kind.')
        if kind == 'organization' and (parent is not None or key != scope.get('organization')):
            report.add('organization_scope', 'incomplete', key, 'resources', 'Unexpected organization root.')
        if kind == 'folder' and not re.fullmatch(r'folders/[1-9][0-9]*', key):
            report.add('folder_scope', 'incomplete', key, 'resources', 'Invalid folder ID.')
        if value.get('kind') == 'pool' and value.get('parent') == foundation and key != pool:
            report.add('other_pool', 'observed', key, 'resources', 'Another pool in the deployment project.')
    if not manifest.get('provider_validation', {}).get('exchange_results') == {
            role: payload['policy']['wif_cel_sha256'][role] for role in ROLES}:
        report.add('provider_validation', 'incomplete', 'providers', 'inventory',
                   'Missing collector evidence of validation and test exchange for the exact role CEL.')
    report.add('collection_interval', 'observed', 'manifest', 'inventory',
               'Results rely on collector-supplied scope, ancestry and effective restrictions at capture time.')


def digest_principal(pool, payload):
    return ('principalSet://iam.googleapis.com/' + pool + '/attribute.image_digest/'
            + payload['roles']['coordinator']['image_digest'])


def reviewed_cel(payload, role, *, strict=False):
    """v1 serializer. No normalization of supposedly equivalent expressions."""
    p = payload['policy']
    cs = 'assertion.submods.confidential_space'
    c = 'assertion.submods.container'
    g = 'assertion.submods.gce'
    gpu = 'assertion.submods.nvidia_gpu'
    zones = p['allowed_zone_prefixes']
    zone = ' || '.join(g + ".zone.startsWith('" + z + "')" for z in sorted(zones, reverse=True))
    clauses = ["assertion.swname == 'CONFIDENTIAL_SPACE'", "assertion.hwmodel == 'GCP_INTEL_TDX'",
               "assertion.dbgstat == 'disabled-since-boot'", "assertion.secboot == true",
               "'STABLE' in " + cs + '.support_attributes', "!('DEBUG' in " + cs + '.support_attributes)',
               cs + '.monitoring_enabled.memory == false',
               'has(assertion.swversion) && assertion.swversion.size() > 0 && int(assertion.swversion[0]) >= '
               + str(p['min_swversion']), '(' + zone + ')' if len(zones) > 1 else zone]
    clauses += [c + '.image_digest == ' + json.dumps(payload['roles'][role]['image_digest']),
                g + '.project_id == ' + json.dumps(p['project_id']),
                'assertion.google_service_accounts == [' + json.dumps(p['service_accounts'][role]) + ']']
    for field in ('cmd_override', 'env_override'):
        ref = c + '.' + field
        empty = '[]' if field == 'cmd_override' else '{}'
        predicate = ref + ' == ' + empty if strict else ref + '.size() == 0'
        clauses.append('(!has(' + ref + ') || ' + predicate + ')')
    if strict:
        clauses += ['type(assertion.swversion) == list',
                    '(type(assertion.swversion[0]) == int || type(assertion.swversion[0]) == string)',
                    "string(assertion.swversion[0]).matches('^[1-9][0-9]{0,8}$')",
                    cs + '.monitoring_enabled == {"memory": false}',
                    'type(' + cs + '.support_attributes) == list',
                    cs + ".support_attributes.all(a, type(a) == string && !a.matches('^[dD][eE][bB][uU][gG]$'))",
                    g + ".zone.matches('^[a-z]+(?:-[a-z]+)+[0-9]+-[a-z]$')",
                    "!('x-ms-local-dev-fake' in assertion)", "!('x-google-local-dev-fake' in assertion)",
                    "!('local_dev_fake' in assertion)", "!('x-nvidia-local-dev-fake' in assertion)" ]
    if role == 'inference' or (strict and role == 'worker' and p['worker_gpu'] == 'h100-spt'):
        clauses += ['has(' + gpu + ')', gpu + ".cc_mode == 'ON'", 'has(' + gpu + '.gpus)',
                    gpu + '.gpus.size() == 1', gpu + ".gpus[0].hwmodel == 'GCP_NVIDIA_H100'"]
        if strict:
            clauses.append(gpu + ".cc_feature == 'SPT'")
    return ' && '.join(clauses)


def strict_cel(payload, role):
    return reviewed_cel(payload, role, strict=True)


def check_providers(providers, payload, pool, report, source):
    expected = {pool + '/providers/' + role: role for role in ROLES}
    seen = set()
    for name, values in providers.items():
        if values.get('disabled') is not False:
            if values.get('disabled') is not True:
                report.add('provider_state', 'incomplete', name, source, 'Provider enabled state unresolved.')
            if values.get('disabled') is True:
                continue
        if values.get('state', 'ACTIVE') != 'ACTIVE':
            report.add('provider_state', 'incomplete', name, source, 'Provider lifecycle state unresolved.')
        if values.get('name', name) != name or values.get('workload_identity_pool_id', pool.rsplit('/', 1)[-1]) != pool.rsplit('/', 1)[-1]:
            report.add('provider_id', 'violation', name, source, 'Provider resource identifiers disagree.')
        if values.get('workload_identity_pool_provider_id', name.rsplit('/', 1)[-1]) != name.rsplit('/', 1)[-1]:
            report.add('provider_id', 'violation', name, source, 'Provider ID differs from inventory name.')
        if any(values.get(k) for k in ('aws', 'saml', 'x509')):
            report.add('provider_type', 'violation', name, source, 'Additional identity provider type configured.')
        if not name.startswith(pool + '/providers/'):
            report.add('provider_scope', 'incomplete', name, source, 'Provider outside the selected pool.')
            continue
        role = expected.get(name)
        if role is None:
            report.add('pool_provider_collision', 'violation', name, source, 'Unapproved enabled provider shares the pool.')
            continue
        seen.add(role)
        oidc = values.get('oidc')
        if (not isinstance(oidc, list) or len(oidc) != 1 or
                oidc[0].get('jwks_json') or oidc[0].get('issuer_uri') != 'https://confidentialcomputing.googleapis.com' or
                oidc[0].get('allowed_audiences') != ['https://sts.googleapis.com'] or
                values.get('attribute_mapping') != {
                    'google.subject': 'assertion.submods.gce.instance_id',
                    'attribute.image_digest': 'assertion.submods.container.image_digest'}):
            report.add('provider_configuration', 'violation', name, source, 'Provider issuer, audience or mapping differs.')
        legacy = reviewed_cel(payload, role)
        expression = strict_cel(payload, role)
        if (values.get('attribute_condition') != expression or hashlib.sha256(expression.encode('utf-8')).hexdigest()
                != payload['policy']['wif_cel_sha256'][role]):
            report.add('reviewed_cel', 'violation', name, source, 'Rendered condition differs from signed reviewed bytes.')
        if values.get('attribute_condition') == legacy:
            report.add('predicate_parity', 'violation', name, source,
                       'Reviewed foundation CEL accepts untyped empty overrides and omits the exact monitoring map.')
            if role == 'inference' or (role == 'worker' and payload['policy']['worker_gpu'] == 'h100-spt'):
                report.add('gpu_profile', 'violation', name, source, 'Foundation CEL omits required GPU feature checks.')
    for role in set(ROLES) - seen:
        report.add('missing_provider', 'incomplete', role, source, 'Required enabled role provider missing.')



# Source hashes record the reviewed foundation/provider and state-key HCL.
# A changed hash needs a fresh semantic review against the rendered plan.
HCL_SOURCES = {
    'tee/infra/gcp/stacks/foundation/wif.tf': 'c05029a6b6389cb577912cb943280c0b972c2e04d8a87a49dbb5a1a13073b130',
    'tee/infra/gcp/stacks/foundation/kms.tf': '39c34f703b476d8ceba30da1c3c11e69d14dc248eeda9d18968fc53a9dba4b7c',
}


ALLOWED_TEE_ENV_OVERRIDES = frozenset()
_TEEGEN_LAUNCH_POLICY_FILES = (
    'tee/infra/gcp/stacks/tee_gen/h100_cc_template.tf',
    'tee/infra/gcp/stacks/key_broker/broker_vm.tf',
)


def check_teegen_launch_policy(root, report):
    """Verify worker and Key-Broker Terraform metadata blocks keep log redirect off and no overrides."""
    for relative in _TEEGEN_LAUNCH_POLICY_FILES:
        tf_path = root / relative
        if not tf_path.is_file():
            report.add(
                'teegen_launch_policy',
                'incomplete',
                relative,
                'source',
                'Required live Terraform launch policy file is missing.',
            )
            continue
        text = tf_path.read_text(encoding='utf-8')
        active_lines = [line for line in text.splitlines() if not line.lstrip().startswith('#')]
        active = '\n'.join(active_lines)
        if not re.search(r'tee-container-log-redirect\s*=\s*"false"', active):
            report.add(
                'teegen_launch_policy',
                'violation',
                relative,
                'source',
                'Missing tee-container-log-redirect = "false" in Confidential Space launch metadata.',
            )
        if not re.search(r'tee-monitoring-memory-enable\s*=\s*"false"', active):
            report.add(
                'teegen_launch_policy',
                'violation',
                relative,
                'source',
                'Missing tee-monitoring-memory-enable = "false" in Confidential Space launch metadata.',
            )
        if not re.search(r'serial-port-enable\s*=\s*"FALSE"', active):
            report.add(
                'teegen_launch_policy',
                'violation',
                relative,
                'source',
                'Missing serial-port-enable = "FALSE" in Confidential Space launch metadata.',
            )
        if re.search(r'\btee-cmd\s*=', active):
            report.add(
                'teegen_launch_policy',
                'violation',
                relative,
                'source',
                'Unexpected tee-cmd override in Confidential Space launch metadata.',
            )
        for env_key in re.findall(r'\b(tee-env-[A-Za-z0-9_.-]+)\s*=', active):
            if env_key not in ALLOWED_TEE_ENV_OVERRIDES:
                report.add(
                    'teegen_launch_policy',
                    'violation',
                    relative,
                    'source',
                    f'Unapproved Confidential Space env override {env_key} in launch metadata.',
                )


def _resolve_swift_verifier_path(root):
    return root / 'macapp/Sources/ThreadlineTEECore/TEEGCPAttestationVerifier.swift'


def source_invariants(root, report):
    is_public_export = (
        (root / 'PUBLIC_EXPORT_MANIFEST.json').is_file()
        or (len(root.parents) > 1 and (root.parents[1] / 'PUBLIC_EXPORT_MANIFEST.json').is_file())
    )
    for relative, expected in HCL_SOURCES.items():
        if is_public_export and not (root / relative).is_file():
            continue
        if hashlib.sha256(read(root / relative)).hexdigest() != expected:
            report.add('hcl_source_revision', 'incomplete', relative, 'source',
                       'Source differs from the reviewed Terraform configuration.')
    check_teegen_launch_policy(root, report)
    py = ast.parse(read(root / 'tee/shared/threadline_tee/gcp.py'))
    swift_path = _resolve_swift_verifier_path(root)
    swift = read(swift_path).decode()
    constants_path = root / 'macapp/Sources/ThreadlineTEECore/TEEProtocolConstants.swift'
    swift_constants = read(constants_path).decode() if constants_path.is_file() else None
    check_constants(
        py,
        swift,
        report,
        swift_constants=swift_constants,
        allow_direct_tee_constants=(swift_path.name == 'TEEGCPAttestationVerifier.swift'),
    )


ISSUER = 'https://confidentialcomputing.googleapis.com'
JWKS = 'https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com'
AUDIENCE = 'https://byblio.ai/threadline/attestation/sync/v1'


def _extract_swift_decl(source, name):
    """Extract single-line or multiline `let <name> ... = <value>` declarations, normalizing whitespace."""
    pattern = (
        r'^\s*(?:(?:public|private|internal|fileprivate|nonisolated|static)\s+)*let\s+'
        + re.escape(name)
        + r'(?:\s*:\s*[^=\n]+)?\s*=\s*(.+?(?:\n\s*[^\n]+?\n\s*\)!)?)\s*$'
    )
    matches = re.findall(pattern, source, re.M)
    return [re.sub(r'\s+', ' ', m).replace('( ', '(').replace(' )', ')') for m in matches]


def check_constants(py, swift, report, swift_constants=None, allow_direct_tee_constants=False):
    expected = {'ISSUER': ISSUER, 'JWKS_URL': JWKS, 'SYNC_AUDIENCE': AUDIENCE,
                'DEFAULT_MIN_SWVERSION': 260400, 'DEFAULT_ALLOWED_ZONE_PREFIXES': ('us-',),
                'BINDING_DOMAIN': b'threadline-gcp-attestation-v1\x00',
                'WORKER_AUDIENCE': AUDIENCE.replace('/sync/', '/worker/'),
                'INFERENCE_AUDIENCE': AUDIENCE.replace('/sync/', '/inference/')}
    actual = {}
    for stmt in py.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            if name in expected:
                try:
                    actual[name] = ast.literal_eval(stmt.value)
                except (SyntaxError, ValueError):
                    pass
    swift_values = {'issuer': '"' + ISSUER + '"', 'audience': '"' + AUDIENCE + '"',
                    'jwksURL': 'URL(string: "' + JWKS + '")!', 'clockSkew': '60',
                    'defaultMinSwVersion': '260400', 'defaultAllowedZonePrefixes': '["us-"]'}
    delegated_names = {
        'issuer': 'gcpIssuer',
        'audience': 'legacySyncAudience',
        'jwksURL': 'gcpJWKSURL',
        'clockSkew': 'maxClockSkewSeconds',
        'defaultMinSwVersion': 'defaultMinSwVersion',
        'defaultAllowedZonePrefixes': 'defaultAllowedZonePrefixes',
    }
    for name, expected_value in expected.items():
        if actual.get(name) != expected_value:
            report.add('python_constant_parity', 'violation', name, 'source', 'Python policy constant differs.')
    for name, expected_value in swift_values.items():
        decl = _extract_swift_decl(swift, name)
        if decl == [expected_value]:
            continue
        # Support delegation from GoogleAttestationVerifier -> ThreadlineTEECore.TEEProtocolConstants
        const_name = delegated_names[name]
        if (swift_constants is not None
                and (decl == ['TEEProtocolConstants.' + const_name] or allow_direct_tee_constants)
                and _extract_swift_decl(swift_constants, const_name) == [expected_value]):
            continue
        report.add('swift_constant_parity', 'violation', name, 'source', 'Swift policy constant differs.')


def modules(root):
    yield from root.get('resources', [])
    for child in root.get('child_modules', []):
        yield from modules(child)


# The corpus is checked against fixed, independent expectations, then replayed
# through the production Python role constructors. Swift and STS observations
# are collected offline by the caller, never by executing a file from this directory.
VECTOR_CASES = ('valid', 'wrong_image', 'wrong_account', 'old_version', 'leading_zero_version',
                'malformed_zone', 'debug_variant', 'cmd_null', 'env_list', 'monitoring_extra',
                'fake_marker', 'gpu_feature', 'wrong_nonce')


def vector_expected(role, case, payload, locus):
    if case == 'gpu_feature':
        return role == 'coordinator' or (role == 'worker' and payload['policy']['worker_gpu'] == 'none')
    if case == 'wrong_nonce':
        return locus == 'wif'
    return case == 'valid'


def python_vectors(payload):
    from ..shared.threadline_tee import gcp
    from copy import deepcopy
    import base64

    p = payload['policy']
    nonce = base64.urlsafe_b64encode(bytes(32)).decode().rstrip('=')
    key = b'k' * 32
    results = {}
    for role in ROLES:
        policy_kw = dict(min_swversion=p['min_swversion'], allowed_zone_prefixes=tuple(p['allowed_zone_prefixes']))
        if role == 'worker':
            policy_kw.update(tls_spki=b't' * 32, runtime_manifest_hash='3' * 64, require_gpu=p['worker_gpu'] == 'h100-spt')
        policy = getattr(gcp.Policy, 'for_' + role)(payload['roles'][role]['image_digest'], p['project_id'],
                                                    p['service_accounts'][role], **policy_kw)
        policy.validate()
        nonces = [gcp.binding_nonce(nonce, key, policy.binding_domain)]
        if role == 'worker':
            nonces.extend([gcp.binding_nonce(nonce, policy.tls_spki, gcp.WORKER_TLS_BINDING_DOMAIN),
                           gcp.binding_nonce(nonce, bytes.fromhex(policy.runtime_manifest_hash), gcp.WORKER_MANIFEST_BINDING_DOMAIN)])
        baseline = dict(iss=ISSUER, aud=policy.audience, iat=1000, nbf=1000, exp=1100, swname='CONFIDENTIAL_SPACE',
                        hwmodel='GCP_INTEL_TDX', dbgstat='disabled-since-boot', secboot=True,
                        google_service_accounts=[policy.service_account], eat_nonce=nonces, swversion=[p['min_swversion']],
                        submods={'container': {'image_digest': policy.image_digest},
                                 'gce': {'project_id': policy.project_id, 'zone': 'us-central1-a'},
                                 'confidential_space': {'support_attributes': ['STABLE'], 'monitoring_enabled': {'memory': False}},
                                 'nvidia_gpu': {'cc_mode': 'ON', 'cc_feature': 'SPT', 'gpus': [{'hwmodel': 'GCP_NVIDIA_H100'}]}})
        observed = {}
        for case in VECTOR_CASES:
            claim = deepcopy(baseline)
            sub = claim['submods']
            updates = {
                'wrong_image': (sub['container'], 'image_digest', 'bad'),
                'wrong_account': (claim, 'google_service_accounts', []),
                'old_version': (claim, 'swversion', [p['min_swversion'] - 1]),
                'leading_zero_version': (claim, 'swversion', ['0' + str(p['min_swversion'])]),
                'malformed_zone': (sub['gce'], 'zone', 'us-!!!'),
                'debug_variant': (sub['confidential_space'], 'support_attributes', ['STABLE', 'dEbUg']),
                'cmd_null': (sub['container'], 'cmd_override', None),
                'env_list': (sub['container'], 'env_override', []),
                'monitoring_extra': (sub['confidential_space'], 'monitoring_enabled', {'memory': False, 'other': False}),
                'fake_marker': (claim, 'local_dev_fake', False),
                'gpu_feature': (sub['nvidia_gpu'], 'cc_feature', 'other'),
                'wrong_nonce': (claim, 'eat_nonce', ['mismatch'])}
            if case in updates:
                target, field, value = updates[case]
                target[field] = value
            try:
                gcp.validate_claims(claim, nonce, key, policy, now=1000)
            except gcp.AttestationError:
                observed[case] = False
            else:
                observed[case] = True
        results[role] = observed
    return results


def vector_gate(directory, payload, report):
    source = 'policy_vectors'
    path = directory / 'parity-v1.json'
    if not path.is_file():
        report.add('policy_vectors', 'incomplete', 'corpus', source, 'Versioned parity corpus evidence absent.')
        return
    evidence = decode(read(path))
    if (evidence.get('schema_version') != 'threadline-policy-parity-v1' or
            evidence.get('wif_cel_sha256') != payload['policy']['wif_cel_sha256'] or
            evidence.get('swift_source_sha256') != hashlib.sha256(
                read(_resolve_swift_verifier_path(Path(__file__).resolve().parents[2]))).hexdigest()):
        report.add('vector_binding', 'incomplete', 'corpus', source, 'Corpus missing source or policy binding.')
        return
    try:
        python = python_vectors(payload)
    except ImportError:
        report.add('python_policy', 'incomplete', 'corpus', source, 'Production role verifier unavailable.')
        return
    for locus, outcomes in [('python', python), ('swift', evidence.get('swift')), ('wif', evidence.get('wif'))]:
        expected_roles = ('coordinator',) if locus == 'swift' else ROLES
        if not isinstance(outcomes, dict) or set(outcomes) != set(expected_roles):
            report.add('vector_coverage', 'incomplete', locus, source, 'Role outcome coverage incomplete.')
            continue
        for role in expected_roles:
            tests = outcomes[role]
            if not isinstance(tests, dict) or set(tests) != set(VECTOR_CASES):
                report.add('vector_coverage', 'incomplete', role, source, 'Mutation coverage incomplete.')
                continue
            if any(tests[c] is not vector_expected(role, c, payload, locus) for c in VECTOR_CASES):
                report.add('vector_parity', 'violation', role, locus, 'Observed outcome differs from scoped expected behavior.')
    report.add('vector_scope', 'observed', 'corpus', source,
               'Python claim checks replayed locally. Swift and STS outcomes are supplied test observations.')


def static(plan_file, vectors, payload, report):
    plan = decode(read(plan_file))
    if not isinstance(plan.get('format_version'), str) or not plan['format_version'].startswith('1.'):
        report.add('plan_version', 'incomplete', 'plan', 'terraform', 'Unknown Terraform plan format.')
    if plan.get('errored') or plan.get('complete') is False:
        report.add('plan_complete', 'incomplete', 'plan', 'terraform', 'Incomplete or errored plan.')
    for change in plan.get('resource_changes', []):
        unknown = change.get('change', {}).get('after_unknown', {})
        if unknown is True:
            report.add('unknown_security_value', 'incomplete', change['address'], 'terraform', 'Unresolved resource.')
            continue
        if any(v for k, v in unknown.items() if k in {
                'attribute_condition', 'attribute_mapping', 'oidc', 'member', 'members', 'role',
                'disabled', 'crypto_key_id', 'key_ring_id', 'project', 'permissions', 'bucket', 'secret_id'}):
            report.add('unknown_security_value', 'incomplete', change['address'], 'terraform', 'Unresolved security input.')
    rows = list(modules(plan['planned_values']['root_module']))
    source_invariants(Path(__file__).resolve().parents[2], report)
    custom_roles = {}
    for row in rows:
        if row['type'] in ('google_project_iam_custom_role', 'google_organization_iam_custom_role'):
            v = row['values']
            if v.get('name') and isinstance(v.get('permissions'), list):
                custom_roles[v['name']] = v['permissions']
    pools = [r['values'].get('name') for r in rows if r['type'] == 'google_iam_workload_identity_pool']
    valid_pools = [p for p in pools if isinstance(p, str) and re.fullmatch(
        r'projects/[1-9][0-9]*/locations/global/workloadIdentityPools/[a-z0-9-]+', p)]
    pool = valid_pools[0] if len(valid_pools) == len(pools) == 1 else ''
    if not pool:
        report.add('pool_name', 'incomplete', 'pool', 'terraform', 'Expected one fully resolved project-number pool.')
    if any(r['values'].get('disabled') is not False for r in rows if r['type'] == 'google_iam_workload_identity_pool'):
        report.add('pool_state', 'incomplete', 'pool', 'terraform', 'Pool enabled state unresolved.')
    project = payload['policy']['project_id']
    project_numbers = {str(row['values'].get('number')) for row in rows
                       if row['type'] == 'google_project' and row['values'].get('project_id') == project}
    if not pool or pool.split('/')[1] not in project_numbers:
        report.add('foundation_project', 'incomplete', 'pool', 'terraform', 'Signed project to pool number mapping unavailable.')
    state_keys, tenant_rings, foundation_rings = set(), set(), set()
    for row in rows:
        v = row['values']
        rid = v.get('id')
        if not isinstance(rid, str):
            continue
        if row['type'] == 'google_kms_key_ring' and v.get('name') == 'threadline-tenants':
            tenant_rings.add(rid)
        if row['type'] == 'google_kms_key_ring' and v.get('name') == 'threadline':
            foundation_rings.add(rid)
        if row['type'] == 'google_kms_crypto_key' and v.get('name') == 'state' and v.get('key_ring') == rid.rsplit('/cryptoKeys/', 1)[0]:
            state_keys.add(rid)
    project_ids = project_numbers | {project}
    state_keys = {key for key in state_keys if key.split('/')[1:2] and key.split('/')[1] in project_ids
                  and key.rsplit('/cryptoKeys/', 1)[0] in foundation_rings}
    if len(state_keys) != 1 or len(tenant_rings) != 1:
        report.add('kms_resources', 'incomplete', 'kms', 'terraform', 'Unique state key and tenant ring not established.')
    providers = {}
    grants = []
    for row in rows:
        kind, v = row['type'], row['values']
        if kind == 'google_iam_workload_identity_pool_provider':
            name = v.get('name') or ''
            if not name or name in providers:
                report.add('provider_id', 'incomplete', 'provider', 'terraform', 'Provider name unresolved or duplicated.')
            providers[name] = v
        if '_iam_' in kind and kind.endswith(('_member', '_binding', '_policy')):
            grants.append(row)
    check_providers(providers, payload, pool, report, 'terraform')
    principal = digest_principal(pool, payload)
    kms_seen = set()
    for row in grants:
        v, kind = row['values'], row['type']
        role = v.get('role', '')
        kms_or_ancestor = kind.startswith(('google_kms_', 'google_project_', 'google_folder_', 'google_organization_'))
        permissions = custom_roles.get(role, [])
        if kind.startswith(('google_project_', 'google_folder_', 'google_organization_')) and (
                role.startswith(('roles/secretmanager.', 'roles/storage.')) or
                any(p.startswith('storage.objects.') or p == 'secretmanager.versions.access' for p in permissions)):
            report.add('ancestor_data_grant', 'violation', row['address'], 'terraform',
                       'Ancestor grant exceeds approved bucket or secret scope.')
        if kms_or_ancestor and (not kind.endswith('_member') or v.get('condition')):
            report.add('unresolved_binding', 'incomplete', row['address'], 'terraform',
                       'Aggregate or conditional grant requires effective-policy evidence.')
        recognized = {'roles/secretmanager.secretAccessor', 'roles/confidentialcomputing.workloadUser',
                      'roles/logging.logWriter', 'roles/cloudkms.admin', 'roles/cloudkms.cryptoKeyEncrypterDecrypter',
                      'roles/cloudkms.cryptoKeyDecrypter', 'roles/cloudkms.cryptoKeyDecrypterViaDelegation',
                      'roles/cloudkms.cryptoKeyEncrypterDecrypterViaDelegation'}
        if kms_or_ancestor and role not in custom_roles and role not in recognized:
            report.add('role_permissions', 'incomplete', row['address'], 'terraform', 'Role permission set unresolved.')
        decryption_role = role in {'roles/cloudkms.cryptoKeyEncrypterDecrypter', 'roles/cloudkms.cryptoKeyDecrypter',
                                   'roles/cloudkms.cryptoKeyEncrypterDecrypterViaDelegation',
                                   'roles/cloudkms.cryptoKeyDecrypterViaDelegation'}
        if kms_or_ancestor and (decryption_role or DECRYPT.intersection(permissions)):
            if not kind.startswith('google_kms_'):
                report.add('inherited_decrypt_grant', 'violation', row['address'], 'terraform',
                           'Ancestor allow policy extends decryption beyond the approved keys.')
            if 'condition' in v and v['condition']:
                report.add('condition', 'incomplete', row['address'], 'terraform', 'Conditional KMS grant requires review.')
            if v.get('member') != principal:
                report.add('unexpected_decrypt_grant', 'violation', row['address'], 'terraform',
                           'KMS grant includes an unexpected principal or binding shape.')
            target = v.get('crypto_key_id') or v.get('key_ring_id') or ''
            if target in state_keys and re.fullmatch(r'projects/[^/]+/locations/[^/]+/keyRings/threadline/cryptoKeys/state', target):
                kms_seen.add('state')
            elif target in tenant_rings and re.fullmatch(r'projects/[^/]+/locations/[^/]+/keyRings/threadline-tenants', target):
                kms_seen.add('tenants')
                report.add('tenant_ring', 'observed', target, 'terraform', 'Grant covers present and future tenant keys.')
            else:
                report.add('kms_target', 'violation', row['address'], 'terraform', 'Unapproved KMS target.')
    if kms_seen != {'state', 'tenants'}:
        report.add('kms_scope', 'incomplete', 'kms', 'terraform',
                   'State and tenant grants were not both established.')
    check_data_grants(rows, grants, payload, pool, report, plan.get('variables', {}))
    for name, var in plan.get('variables', {}).items():
        if name == 'attested_grants_enabled' and var.get('value') is False:
            report.add('grants_disabled', 'incomplete', 'foundation', 'terraform', 'Attested grants intentionally disabled.')
    report.add('effective_iam', 'observed', 'plan', 'terraform',
               'Static scope covers rendered grants. Inherited access requires live collection.')
    if not any(r['type'] == 'google_kms_key_ring' and r['values'].get('name') == 'threadline-tenants' for r in rows):
        report.add('hosted_stack', 'incomplete', 'tenant-ring', 'terraform', 'Hosted tenant ring missing from plan.')
    vector_gate(vectors, payload, report)


# ---- Release-mode production hardening (positive Rekor pin + static scans) ----

PROD_REKOR_ORIGIN_PREFIX = 'rekor.sigstore.dev'
PROD_REKOR_LOG_IDS = frozenset({
    # Public-good Sigstore Rekor (rekor.sigstore.dev). The ID is the SHA-256 of the DER public key at
    # https://rekor.sigstore.dev/api/v1/log/publicKey; anyone can recompute it.
    'c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d',
})
_STAGING_MARKERS = ('staging', 'example', 'localhost', 'test', 'fixture', 'offline')
_VERIFY_FALSE_RE = re.compile(r"verify_signature['\"]?\s*(?:=|:)\s*False\b")
_SKIP_DIRS = {'tests', 'scripts',  # scripts/ = local e2e harnesses, never shipped in images
               'venv', '.venv', '__pycache__', 'node_modules', '.git', 'site-packages'}


def _load_roots_json(path):
    doc = decode(read(Path(path)))
    if not isinstance(doc, dict) or not isinstance(doc.get('rekor_logs'), list):
        raise ValueError('roots_shape')
    return doc


PROD_REKOR_ALGORITHMS = frozenset({'ecdsa-p256-sha256', 'ecdsa-p256', 'ecdsa_p256'})
# ASN.1 DER SubjectPublicKeyInfo prefix for an uncompressed 65-byte NIST P-256 public key.
_P256_SPKI_HEADER = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200')


def _rekor_pubkey_matches_log_id(log, expected_lid):
    pub_b64 = log.get('pubkey_b64')
    if not isinstance(pub_b64, str):
        return False
    try:
        raw = base64.b64decode(pub_b64.encode('ascii'), validate=True)
    except Exception:
        return False
    der = (_P256_SPKI_HEADER + raw) if len(raw) == 65 and raw[0] == 0x04 else raw
    return hashlib.sha256(der).hexdigest() == expected_lid


def check_production_rekor(mac_roots_path, broker_roots_path, report, allow_staging=False,
                           allowed_rekor_log_ids=None):
    """Positive-pin production Rekor: both roots must pin the public-good log and match each other."""
    try:
        mac = _load_roots_json(mac_roots_path)
        broker = _load_roots_json(broker_roots_path)
    except (ValueError, OSError, KeyError, TypeError):
        report.add('rekor_roots_load', 'incomplete', 'roots-v1.json', 'roots', 'Roots files unreadable or malformed.')
        return
    pinned_ids = frozenset(x.lower() for x in (allowed_rekor_log_ids or PROD_REKOR_LOG_IDS))
    if not allow_staging:
        for label, doc in (('mac_roots', mac), ('broker_roots', broker)):
            logs = doc['rekor_logs']
            if not logs:
                report.add('rekor_pin_missing', 'violation', label, 'roots', 'No Rekor log pinned.')
            for log in logs:
                origin = str(log.get('origin', ''))
                lid = str(log.get('log_id_hex', '')).lower()
                if any(m in origin.lower() for m in _STAGING_MARKERS):
                    report.add('rekor_staging_origin', 'violation', label, 'roots',
                               'Staging/example Rekor origin in release mode.')
                elif (not origin.startswith(PROD_REKOR_ORIGIN_PREFIX)
                      or not re.fullmatch(r'[0-9a-f]{64}', lid) or lid not in pinned_ids
                      or str(log.get('algorithm', '')) not in PROD_REKOR_ALGORITHMS
                      or not _rekor_pubkey_matches_log_id(log, lid)):
                    report.add('rekor_not_production_pin', 'violation', label, 'roots',
                               'Rekor log origin, 64-hex log_id, public key hash or algorithm is not the pinned production log.')
    def _decode_pub(val):
        if not isinstance(val, str):
            return None
        try:
            return base64.b64decode(val.encode('ascii'), validate=True)
        except Exception:
            return val

    def norm(doc):
        return (sorted((l.get('log_id_hex'), l.get('origin'), l.get('algorithm'), _decode_pub(l.get('pubkey_b64')))
                       for l in doc['rekor_logs']),
                sorted((k.get('key_id'), k.get('algorithm', 'ed25519'),
                        _decode_pub(k.get('ed25519_pubkey_b64')), _decode_pub(k.get('pubkey_b64')))
                       for k in doc.get('root_keys', [])),
                doc.get('signature_threshold'))
    if norm(mac) != norm(broker):
        report.add('rekor_roots_mismatch', 'violation', 'roots-v1.json', 'roots',
                   'Mac and broker roots differ (Rekor logs, root keys or threshold).')


def check_no_unverified_signature(root, report):
    """Reject ``verify_signature=False`` / ``verify_signature: False`` in production Python paths."""
    root = Path(root)
    for path in sorted(root.rglob('*.py')):
        rel = path.relative_to(root)
        if any(part in _SKIP_DIRS for part in rel.parts[:-1]) or rel.name.startswith('test_'):
            continue
        try:
            text = path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError):
            report.add('verify_signature_scan', 'incomplete', str(rel), 'source', 'Unreadable Python file.')
            continue
        for lineno in _verify_false_lines(text):
            report.add('verify_signature_false', 'violation', f'{rel}:{lineno}', 'source',
                       'Disabled JWT signature verification is forbidden outside tests.')


def _is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def _verify_false_lines(text):
    """Line numbers of real code that disables signature verification (AST; ignores strings/comments)."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [n for n, line in enumerate(text.splitlines(), 1)
                if _VERIFY_FALSE_RE.search(line.split('#', 1)[0])]
    lines = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == 'verify_signature' and _is_false(node.value):
            lines.add(node.value.lineno)
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value == 'verify_signature' and _is_false(v):
                    lines.add(v.lineno)
        elif isinstance(node, ast.Assign) and _is_false(node.value):
            for t in node.targets:
                if (isinstance(t, ast.Name) and t.id == 'verify_signature') or (
                        isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant)
                        and t.slice.value == 'verify_signature'):
                    lines.add(node.lineno)
    return sorted(lines)


def release_check_main(args):
    report = Report()
    check_production_rekor(args.mac_roots, args.broker_roots, report, allow_staging=args.allow_staging)
    check_no_unverified_signature(args.source_root, report)
    print(json.dumps({'scope': 'release', 'exit_code': report.code, 'allow_staging': bool(args.allow_staging),
                      'findings': report.findings}, sort_keys=True))
    return report.code


def main(argv=None):
    from .trust_bundle import BundleError, load_roots, verify_bundle_file
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    rel = modes.add_parser('release', help='Production release gate: Rekor pin + static scans')
    rel.add_argument('--mac-roots', required=True, type=Path)
    rel.add_argument('--broker-roots', required=True, type=Path)
    rel.add_argument('--source-root', required=True, type=Path)
    rel.add_argument('--allow-staging', action='store_true',
                     help='Explicit offline dev/test only; never use for a real release.')
    for mode in ('static', 'live'):
        sub = modes.add_parser(mode)
        sub.add_argument('--trust-bundle', required=True, type=Path)
        sub.add_argument('--release-sha256', required=True)
        sub.add_argument('--trust-roots', '--roots', dest='trust_roots', type=Path)
        sub.add_argument('--transparency', choices=('required', 'signature-only'), default='required')
        if mode == 'static':
            sub.add_argument('--plan-json', required=True, type=Path)
            sub.add_argument('--policy-vectors', required=True, type=Path)
        else:
            sub.add_argument('--inventory', required=True, type=Path)
            sub.add_argument('--inventory-sha256')
            sub.add_argument('--max-age-seconds', required=True, type=int)
    args = parser.parse_args(argv)
    if args.mode == 'release':
        return release_check_main(args)
    if not re.fullmatch(r'[0-9a-f]{64}', args.release_sha256):
        parser.error('--release-sha256 requires 64 lowercase hexadecimal digits')
    if args.mode == 'live' and args.max_age_seconds < 1:
        parser.error('--max-age-seconds must be positive')
    if getattr(args, 'inventory_sha256', None) is not None and not re.fullmatch(r'[0-9a-f]{64}', args.inventory_sha256):
        parser.error('--inventory-sha256 requires 64 lowercase hexadecimal digits')
    now = int(time.time())
    report = Report()
    try:
        release = verify_bundle_file(args.trust_bundle, load_roots(args.trust_roots),
                                     args.release_sha256, transparency=args.transparency, now=now)
    except (BundleError, OSError, ValueError):
        report.add('release_authentication', 'unauthenticated', 'release', 'bundle',
                   'Release authentication or independent root selection failed.')
    except Exception:
        report.add('audit_internal', 'internal_error', 'release', 'audit', 'Internal release verifier failure.')
    else:
        try:
            if args.mode == 'static':
                static(args.plan_json, args.policy_vectors, release.payload, report)
            else:
                inventory(args.inventory, release.payload, now, args.max_age_seconds, report, args.inventory_sha256)
        except (ValueError, OSError, AttributeError, KeyError, TypeError, RecursionError):
            report.add('input_shape', 'incomplete', args.mode, 'input', 'Required evidence malformed or unavailable.')
        except Exception:
            report.add('audit_internal', 'internal_error', args.mode, 'audit', 'Internal audit failure.')
    print(json.dumps({'scope': args.mode, 'exit_code': report.code, **report.evidence, 'findings': report.findings}, sort_keys=True))
    return report.code


def check_data_grants(rows, grants, payload, pool, report, variables):
    secrets = {}
    buckets = {}
    accounts = {}
    for row in rows:
        v = row['values']
        key = row.get('index', row['name'])
        if row['type'] == 'google_secret_manager_secret':
            for field in ('id', 'name', 'secret_id'):
                if v.get(field):
                    secrets[v[field]] = key
        elif row['type'] == 'google_storage_bucket':
            for field in ('id', 'name'):
                if v.get(field):
                    buckets[v[field]] = key
        elif row['type'] == 'google_service_account' and v.get('email'):
            accounts[v['account_id']] = 'serviceAccount:' + v['email']
    readers = {
        'inference_capability': {'coordinator', 'worker', 'inference'},
        'worker_coordinator_token': {'worker', 'coordinator'}, 'ops_capability': {'coordinator'},
        'ops_admin_token': {'coordinator'}, 'worker_provider_a_key': {'worker'},
        'worker_provider_b_key': {'worker'}}
    bucket_roles = {'publication': {'objectCreator', 'objectViewer'}, 'authority': {'objectUser'},
                    'keys': {'objectCreator', 'objectViewer'}, 'state': {'objectUser'}}
    principal_roles = {digest_principal(pool, {'roles': {'coordinator': payload['roles'][r]}}): r for r in ROLES}
    secret_seen, bucket_seen, hosted_seen = set(), set(), set()
    runner_seen = False
    hosted_account = variables.get('hosted_service_account', {}).get('value')
    hosted_enabled = variables.get('hosted_grants_enabled', {}).get('value', True) and hosted_account
    for row in grants:
        v, kind = row['values'], row['type']
        member = v.get('member', '')
        if kind.startswith('google_secret_manager_secret_iam_'):
            key = secrets.get(v.get('secret_id'))
            role = principal_roles.get(member)
            if (key == 'ops_capability' and member and member == accounts.get('tl-runner')
                    and v.get('role') == 'roles/secretmanager.secretAccessor'):
                runner_seen = True
                report.add('runner_ops_capability', 'observed', row['address'], 'terraform',
                           'Runner can read the operational capability.')
            elif role not in readers.get(key, set()) or v.get('role') != 'roles/secretmanager.secretAccessor':
                report.add('secret_grant', 'violation', row['address'], 'terraform', 'Unexpected secret access grant.')
            else:
                secret_seen.add((key, role))
                report.add('secret_authority', 'observed', row['address'], 'terraform', 'Role-specific secret access.')
        elif kind.startswith('google_storage_bucket_iam_'):
            key = buckets.get(v.get('bucket'))
            role = v.get('role', '').removeprefix('roles/storage.')
            if member in principal_roles and principal_roles[member] == 'coordinator' and role in bucket_roles.get(key, set()):
                bucket_seen.add((key, role))
            elif (row['name'] == 'hosted' and key in {'publication', 'authority', 'keys'}
                  and role == 'objectViewer' and hosted_enabled and member == 'serviceAccount:' + hosted_account):
                hosted_seen.add(key)
                report.add('hosted_object_reader', 'observed', row['address'], 'terraform',
                           'Hosted service account can read protected bucket objects.')
            else:
                report.add('bucket_grant', 'violation', row['address'], 'terraform', 'Unexpected bucket access.')
        elif kind.startswith(('google_project_', 'google_folder_', 'google_organization_', 'google_kms_')):
            if v.get('role') in {'roles/owner', 'roles/editor', 'roles/viewer'}:
                report.add('basic_role', 'violation', row['address'], 'terraform', 'Broad basic grant.')
            if v.get('role') == 'roles/cloudkms.admin':
                report.add('can_change_policy', 'observed', row['address'], 'terraform', 'KMS administration grant.')
    if not runner_seen:
        report.add('runner_grant', 'incomplete', 'ops_capability', 'terraform', 'Runner ops capability grant missing.')
    if hosted_enabled and hosted_seen != {'publication', 'authority', 'keys'}:
        report.add('hosted_reader_coverage', 'incomplete', 'hosted', 'terraform', 'Expected hosted object readers missing.')
    if any((k, r) not in secret_seen for k, rs in readers.items() for r in rs):
        report.add('secret_coverage', 'incomplete', 'secrets', 'terraform', 'Missing expected secret grants.')
    if any((k, r) not in bucket_seen for k, rs in bucket_roles.items() for r in rs):
        report.add('bucket_coverage', 'incomplete', 'buckets', 'terraform', 'Missing expected bucket grants.')


if __name__ == '__main__':
    raise SystemExit(main())
