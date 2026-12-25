import hashlib
import json

from tee.verify import policy_audit as audit


def test_hash_mismatch_precedes_json(tmp_path):
    (tmp_path / 'resources.json').write_bytes(b'broken')
    (tmp_path / 'manifest.json').write_text(json.dumps({
        'schema_version': 'threadline-iam-inventory-v1', 'captured_at': 1000,
        'collector': 'fixture', 'files': {'resources.json': '0' * 64},
        'collection_failures': [], 'scope': {},
    }))
    result = audit.Report()
    audit.inventory(tmp_path, {}, 1001, 60, result)
    assert result.code == 3


def test_stale_partial_snapshot_reports_gaps(tmp_path):
    raw = b'[]'
    (tmp_path / 'resources.json').write_bytes(raw)
    (tmp_path / 'manifest.json').write_text(json.dumps({
        'schema_version': 'threadline-iam-inventory-v1', 'captured_at': 1000,
        'collector': 'fixture', 'files': {'resources.json': hashlib.sha256(raw).hexdigest()},
        'collection_failures': [], 'scope': {},
    }))
    result = audit.Report()
    audit.inventory(tmp_path, {}, 2000, 60, result)
    assert result.code == 5
    assert {'inventory_age', 'inventory_coverage'} <= {f['rule_id'] for f in result.findings}


def test_inherited_custom_decryption_and_admin_are_separate():
    result = audit.Report()
    resources = {'key': {'kind': 'key', 'parent': 'ring'}, 'ring': {'kind': 'ring', 'parent': 'project'},
                 'project': {'kind': 'project', 'parent': 'org'}, 'org': {'kind': 'organization', 'parent': None}}
    policies = {'project': {'version': 1, 'bindings': [
        {'role': 'custom/a', 'members': ['serviceAccount:other']},
        {'role': 'custom/b', 'members': ['user:admin']}]}}
    roles = {'custom/a': ['cloudkms.cryptoKeyVersions.useToDecryptViaDelegation'],
             'custom/b': ['cloudkms.cryptoKeys.setIamPolicy']}
    audit.effective_iam(resources, policies, roles, ['key'], 'allowed', result)
    assert result.code == 4
    findings = {f['rule_id'] for f in result.findings}
    assert {'unexpected_decrypt_grant', 'can_change_policy', 'iam_policy_missing'} <= findings


def release():
    return {'roles': {r: {'image_digest': 'sha256:' + str(i) * 64} for i, r in enumerate(audit.ROLES)},
            'policy': {'project_id': 'fixture', 'service_accounts': {r: r + '@fixture' for r in audit.ROLES},
                       'allowed_zone_prefixes': ['us-'], 'min_swversion': 260400, 'worker_gpu': 'none',
                       'inference_gpu': 'h100-spt', 'wif_cel_sha256': {}}}


def test_current_wif_drift_and_pool_collision():
    p = release()
    pool = 'projects/12/locations/global/workloadIdentityPools/test'
    providers = {}
    for role in audit.ROLES:
        expr = audit.reviewed_cel(p, role)
        p['policy']['wif_cel_sha256'][role] = hashlib.sha256(expr.encode()).hexdigest()
        providers[pool + '/providers/' + role] = {
            'attribute_condition': expr, 'oidc': [{'issuer_uri': 'https://confidentialcomputing.googleapis.com',
                                                   'allowed_audiences': ['https://sts.googleapis.com']}],
            'attribute_mapping': {'google.subject': 'assertion.submods.gce.instance_id',
                                  'attribute.image_digest': 'assertion.submods.container.image_digest'}}
    providers[pool + '/providers/shadow'] = dict(providers[pool + '/providers/worker'])
    providers[pool + '/providers/worker']['attribute_condition'] += ' || true'
    result = audit.Report()
    audit.check_providers(providers, p, pool, result, 'providers')
    rules = {f['rule_id'] for f in result.findings}
    assert {'reviewed_cel', 'pool_provider_collision', 'predicate_parity', 'gpu_profile'} <= rules
    assert result.code == 4


def test_reviewed_strict_policy_bytes_can_pass():
    p = release()
    pool = 'projects/12/locations/global/workloadIdentityPools/test'
    providers = {}
    for role in audit.ROLES:
        expr = audit.strict_cel(p, role)
        p['policy']['wif_cel_sha256'][role] = hashlib.sha256(expr.encode()).hexdigest()
        providers[pool + '/providers/' + role] = {
            'attribute_condition': expr, 'disabled': False,
            'oidc': [{'issuer_uri': 'https://confidentialcomputing.googleapis.com',
                      'allowed_audiences': ['https://sts.googleapis.com']}],
            'attribute_mapping': {'google.subject': 'assertion.submods.gce.instance_id',
                                  'attribute.image_digest': 'assertion.submods.container.image_digest'}}
    result = audit.Report()
    audit.check_providers(providers, p, pool, result, 'providers')
    assert result.code == 0


def inventory_fixture(tmp_path, p=None):
    p = p or release()
    project = 'projects/12'
    host = 'projects/13'
    pool = project + '/locations/global/workloadIdentityPools/test'
    state_ring = project + '/locations/us/keyRings/threadline'
    tenant_ring = host + '/locations/us/keyRings/threadline-tenants'
    key = state_ring + '/cryptoKeys/state'
    org = 'organizations/123'
    resources = {org: {'kind': 'organization', 'parent': None},
                 project: {'kind': 'project', 'parent': org, 'project_id': p['policy']['project_id']},
                 host: {'kind': 'project', 'parent': org, 'project_id': 'hosted'},
                 pool: {'kind': 'pool', 'parent': project, 'disabled': False},
                 state_ring: {'kind': 'ring', 'parent': project},
                 key: {'kind': 'key', 'parent': state_ring},
                 tenant_ring: {'kind': 'ring', 'parent': host}}
    policies = {k: {'version': 3, 'bindings': []} for k in resources}
    member = audit.digest_principal(pool, p)
    for resource in (key, tenant_ring):
        policies[resource]['bindings'].append({'role': 'custom/a', 'members': [member]})
    roles = {'custom/a': ['cloudkms.cryptoKeyVersions.useToDecrypt']}
    providers = {}
    for role in audit.ROLES:
        expr = audit.strict_cel(p, role)
        p['policy']['wif_cel_sha256'][role] = hashlib.sha256(expr.encode()).hexdigest()
        providers[pool + '/providers/' + role] = {
            'disabled': False, 'attribute_condition': expr, 'oidc': [{'issuer_uri': 'https://confidentialcomputing.googleapis.com',
                                                                     'allowed_audiences': ['https://sts.googleapis.com']}],
            'attribute_mapping': {'google.subject': 'assertion.submods.gce.instance_id',
                                  'attribute.image_digest': 'assertion.submods.container.image_digest'}}
    manifest = {'schema_version': 'threadline-iam-inventory-v1', 'captured_at': 1000, 'collector': 'fixture',
                'files': {}, 'collection_failures': [], 'scope': {'organization': org, 'foundation_project': project,
                    'hosted_project': host, 'pool': pool, 'state_key': key, 'tenant_ring': tenant_ring},
                'coverage': dict.fromkeys(('ancestors', 'both_projects', 'all_pool_providers', 'all_ring_keys',
                        'allow_and_deny', 'role_permissions', 'delegation_and_keys', 'groups_and_principal_sets',
                        'boundary_policies', 'policy_changers'), True),
                'provider_validation': {'exchange_results': dict(p['policy']['wif_cel_sha256'])}}
    for name, data in {'resources': resources, 'policies': policies, 'roles': roles, 'providers': providers,
                       'groups': {}, 'restrictions': {}, 'authorities': []}.items():
        name += '.json'
        raw = json.dumps(data).encode()
        manifest['files'][name] = hashlib.sha256(raw).hexdigest()
        (tmp_path / name).write_bytes(raw)
    (tmp_path / 'manifest.json').write_text(json.dumps(manifest))
    return p, manifest


def test_complete_scoped_inventory_and_missing_ring(tmp_path):
    p, manifest = inventory_fixture(tmp_path)
    result = audit.Report()
    audit.inventory(tmp_path, p, 1010, 60, result)
    assert result.code == 0, result.findings
    resources = json.loads((tmp_path / 'resources.json').read_bytes())
    del resources[manifest['scope']['tenant_ring']]
    raw = json.dumps(resources).encode()
    (tmp_path / 'resources.json').write_bytes(raw)
    manifest['files']['resources.json'] = hashlib.sha256(raw).hexdigest()
    (tmp_path / 'manifest.json').write_text(json.dumps(manifest))
    incomplete = audit.Report()
    audit.inventory(tmp_path, p, 1010, 60, incomplete)
    assert incomplete.code == 5


def test_missing_scope_and_manifest_pin(tmp_path):
    p, manifest = inventory_fixture(tmp_path)
    manifest['scope'] = {}
    (tmp_path / 'manifest.json').write_text(json.dumps(manifest))
    result = audit.Report()
    audit.inventory(tmp_path, p, 1010, 60, result)
    assert result.code == 5
    rejected = audit.Report()
    audit.inventory(tmp_path, p, 1010, 60, rejected, '0' * 64)
    assert rejected.code == 3
    assert rejected.evidence['inventory_sha256'] == hashlib.sha256((tmp_path / 'manifest.json').read_bytes()).hexdigest()


def test_authenticated_cli_live_scope_and_manifest_pin(tmp_path, monkeypatch, capsys):
    from tee.verify.tests.test_trust_bundle import make_fixture, NOW

    def bind_policy(payload):
        payload['policy']['wif_cel_sha256'] = {role: hashlib.sha256(audit.strict_cel(payload, role).encode()).hexdigest()
                                               for role in audit.ROLES}
    roots, envelope, pin = make_fixture(edit_payload=bind_policy)
    roots['policy']['wif_cel_sha256'] = dict(envelope['payload']['policy']['wif_cel_sha256'])
    bundle = tmp_path / 'bundle.json'
    root = tmp_path / 'roots.json'
    bundle.write_text(json.dumps(envelope))
    root.write_text(json.dumps(roots))
    _, manifest = inventory_fixture(tmp_path, envelope['payload'])
    manifest['captured_at'] = NOW
    raw = json.dumps(manifest).encode()
    (tmp_path / 'manifest.json').write_bytes(raw)
    monkeypatch.setattr(audit.time, 'time', lambda: NOW)
    args = ['live', '--trust-bundle', str(bundle), '--roots', str(root), '--release-sha256', pin,
            '--inventory', str(tmp_path), '--max-age-seconds', '60', '--inventory-sha256']
    assert audit.main(args + [hashlib.sha256(raw).hexdigest()]) == 0
    assert json.loads(capsys.readouterr().out)['scope'] == 'live'
    assert audit.main(args + ['0' * 64]) == 3
    assert json.loads(capsys.readouterr().out)['findings'][0]['rule_id'] == 'manifest_digest'


def test_static_plan_and_cross_language_corpus(tmp_path):
    from pathlib import Path

    p, manifest = inventory_fixture(tmp_path)
    pool = manifest['scope']['pool']
    rows = []

    def row(kind, name, values, index=None):
        r = {'type': kind, 'name': name, 'values': values, 'address': kind + '.' + name}
        if index is not None:
            r.update(index=index, address=r['address'] + '[' + json.dumps(index) + ']')
        rows.append(r)

    def principal(role):
        return ('principalSet://iam.googleapis.com/' + pool + '/attribute.image_digest/'
                + p['roles'][role]['image_digest'])

    row('google_iam_workload_identity_pool', 'space', {'name': pool, 'disabled': False})
    for name, provider in json.loads((tmp_path / 'providers.json').read_bytes()).items():
        row('google_iam_workload_identity_pool_provider', 'workload', dict(name=name, **provider), name.rsplit('/', 1)[-1])
    row('google_project', 'this', {'project_id': p['policy']['project_id'], 'number': '12'})
    state_key = manifest['scope']['state_key']
    state_ring = state_key.rsplit('/cryptoKeys/', 1)[0]
    row('google_kms_key_ring', 'state', {'name': 'threadline', 'id': state_ring})
    row('google_kms_crypto_key', 'state', {'name': 'state', 'id': state_key, 'key_ring': state_ring})
    row('google_kms_key_ring', 'tenants', {'name': 'threadline-tenants', 'id': manifest['scope']['tenant_ring']})
    for kind, field, target in [('crypto_key', 'crypto_key_id', 'state_key'), ('key_ring', 'key_ring_id', 'tenant_ring')]:
        row('google_kms_' + kind + '_iam_member', 'coord', {
            field: manifest['scope'][target], 'role': 'roles/cloudkms.cryptoKeyEncrypterDecrypter', 'member': principal('coordinator')})
    for key, roles in {'publication': ['objectViewer', 'objectCreator'], 'authority': ['objectUser'],
                       'keys': ['objectViewer', 'objectCreator'], 'state': ['objectUser']}.items():
        bucket = 'fixture-threadline-' + key
        row('google_storage_bucket', 'bucket', {'name': bucket}, key)
        for role in roles:
            row('google_storage_bucket_iam_member', 'coordinator', {
                'bucket': bucket, 'member': principal('coordinator'), 'role': 'roles/storage.' + role}, key + role)
    for key, roles in {'inference_capability': audit.ROLES, 'worker_coordinator_token': ('worker', 'coordinator'),
                       'ops_capability': ('coordinator',), 'ops_admin_token': ('coordinator',),
                       'worker_provider_a_key': ('worker',), 'worker_provider_b_key': ('worker',)}.items():
        row('google_secret_manager_secret', 'threadline', {'secret_id': key}, key)
        for role in roles:
            row('google_secret_manager_secret_iam_member', 'attested', {
                'secret_id': key, 'member': principal(role), 'role': 'roles/secretmanager.secretAccessor'}, key + role)
    row('google_service_account', 'tl', {'account_id': 'tl-runner', 'email': 'tl-runner@fixture.iam.gserviceaccount.com'})
    row('google_secret_manager_secret_iam_member', 'runner_ops', {
        'secret_id': 'ops_capability', 'member': 'serviceAccount:tl-runner@fixture.iam.gserviceaccount.com',
        'role': 'roles/secretmanager.secretAccessor'})
    path = tmp_path / 'plan.json'
    plan = {'format_version': '1.2', 'planned_values': {'root_module': {'resources': rows}}}
    path.write_text(json.dumps(plan))
    swift_path = audit._resolve_swift_verifier_path(Path(audit.__file__).resolve().parents[2])
    evidence = {'schema_version': 'threadline-policy-parity-v1', 'swift_source_sha256': hashlib.sha256(swift_path.read_bytes()).hexdigest(),
                'wif_cel_sha256': p['policy']['wif_cel_sha256']}
    for locus, roles in [('swift', ['coordinator']), ('wif', audit.ROLES)]:
        evidence[locus] = {r: {c: audit.vector_expected(r, c, p, locus) for c in audit.VECTOR_CASES} for r in roles}
    (tmp_path / 'parity-v1.json').write_text(json.dumps(evidence))
    report = audit.Report()
    audit.static(path, tmp_path, p, report)
    assert report.code == 0, report.findings
    evidence['swift']['coordinator']['wrong_image'] = True
    (tmp_path / 'parity-v1.json').write_text(json.dumps(evidence))
    rows[1]['values']['oidc'][0]['jwks_json'] = '{}'
    row('google_project_iam_member', 'excess', {'role': 'roles/secretmanager.secretAccessor', 'member': 'allUsers'})
    path.write_text(json.dumps(plan))
    report = audit.Report()
    audit.static(path, tmp_path, p, report)
    assert report.code == 4
    assert {'provider_configuration', 'vector_parity', 'ancestor_data_grant'} <= {f['rule_id'] for f in report.findings}


def test_coordinator_ancestor_grant_is_excessive(tmp_path):
    p, manifest = inventory_fixture(tmp_path)
    policies = json.loads((tmp_path / 'policies.json').read_bytes())
    policies[manifest['scope']['organization']]['bindings'] = policies[manifest['scope']['state_key']]['bindings']
    raw = json.dumps(policies).encode()
    (tmp_path / 'policies.json').write_bytes(raw)
    manifest['files']['policies.json'] = hashlib.sha256(raw).hexdigest()
    (tmp_path / 'manifest.json').write_text(json.dumps(manifest))
    report = audit.Report()
    audit.inventory(tmp_path, p, 1010, 60, report)
    assert report.code == 4
    assert any(f['rule_id'] == 'excessive_decrypt_scope' for f in report.findings)


def test_foundation_wif_tf_matches_strict_cel_without_violations():
    from pathlib import Path
    import re
    import pytest

    root = Path(audit.__file__).resolve().parents[2]
    wif_path = Path(audit.__file__).resolve().parents[1] / 'infra/gcp/stacks/foundation/wif.tf'
    if not wif_path.is_file() and (root / 'PUBLIC_EXPORT_MANIFEST.json').is_file():
        pytest.skip('legacy foundation/wif.tf is excluded from the public TEE export')
    text = wif_path.read_text()
    # Verify HCL_SOURCES hash matches current wif.tf
    assert hashlib.sha256(wif_path.read_bytes()).hexdigest() == audit.HCL_SOURCES['tee/infra/gcp/stacks/foundation/wif.tf']
    # Verify strict CEL predicates are present in wif.tf
    assert "assertion.submods.nvidia_gpu.cc_feature == 'SPT'" in text
    assert 'assertion.submods.confidential_space.monitoring_enabled == {\\"memory\\": false}' in text
    assert "a.matches('^[dD][eE][bB][uU][gG]$')" in text
    assert "assertion.submods.container.cmd_override == []" in text
    assert "assertion.submods.container.env_override == {}" in text
    for marker in ('x-ms-local-dev-fake', 'x-google-local-dev-fake', 'local_dev_fake', 'x-nvidia-local-dev-fake'):
        assert f"!('{marker}' in assertion)" in text

    # Render the exact attribute_condition produced by wif.tf for each role and verify zero violations
    p = release()
    pool = 'projects/12/locations/global/workloadIdentityPools/test'

    def _extract_hcl_list(name: str) -> list[str]:
        m = re.search(rf'{name}\s*=\s*\[(.*?)\n\s*\]', text, re.S)
        assert m, f'missing {name}'
        items = []
        for line in m.group(1).splitlines():
            s = line.strip().rstrip(',')
            if not s or s.startswith('#'):
                continue
            if 'var.allow_eu_zone' in s:
                items.append("assertion.submods.gce.zone.startsWith('us-')")
            else:
                val = json.loads(s)
                val = val.replace('${var.min_swversion}', str(p['policy']['min_swversion']))
                items.append(val)
        return items

    common = _extract_hcl_list('wif_common_conditions')
    no_override = _extract_hcl_list('wif_no_override_conditions')
    strict_extra = _extract_hcl_list('wif_strict_conditions')
    gpu_block = re.search(r'inference\s*=\s*\[(.*?)\n\s*\]', text, re.S)
    assert gpu_block
    gpu_inf = [json.loads(l.strip().rstrip(',')) for l in gpu_block.group(1).splitlines() if l.strip()]

    providers = {}
    for role in audit.ROLES:
        per_role = [
            f"assertion.submods.container.image_digest == {json.dumps(p['roles'][role]['image_digest'])}",
            f"assertion.submods.gce.project_id == {json.dumps(p['policy']['project_id'])}",
            f"assertion.google_service_accounts == [{json.dumps(p['policy']['service_accounts'][role])}]",
        ]
        expr = ' && '.join(common + per_role + no_override + strict_extra + (gpu_inf if role == 'inference' else []))
        assert expr == audit.strict_cel(p, role), f'{role} mismatch'
        p['policy']['wif_cel_sha256'][role] = hashlib.sha256(expr.encode('utf-8')).hexdigest()
        providers[pool + '/providers/' + role] = {
            'attribute_condition': expr, 'disabled': False,
            'oidc': [{'issuer_uri': 'https://confidentialcomputing.googleapis.com',
                      'allowed_audiences': ['https://sts.googleapis.com']}],
            'attribute_mapping': {'google.subject': 'assertion.submods.gce.instance_id',
                                  'attribute.image_digest': 'assertion.submods.container.image_digest'},
        }
    report = audit.Report()
    audit.check_providers(providers, p, pool, report, 'providers')
    assert report.code == 0, report.findings
    rules = {f['rule_id'] for f in report.findings}
    assert 'predicate_parity' not in rules
    assert 'gpu_profile' not in rules


def test_teegen_launch_policy_clean_and_violation_detection(tmp_path):
    from pathlib import Path

    root = Path(audit.__file__).resolve().parents[2]
    report = audit.Report()
    audit.check_teegen_launch_policy(root, report)
    assert report.code == 0, report.findings

    # Mutate both log-redirect and env override (with both live TF files present) and verify violation detection.
    for sub, mutator in (
        ('tee/infra/gcp/stacks/tee_gen/h100_cc_template.tf', lambda t: t.replace('tee-container-log-redirect   = "false"', 'tee-container-log-redirect   = "true"')),
        ('tee/infra/gcp/stacks/key_broker/broker_vm.tf', lambda t: t.replace('enable-oslogin               = "FALSE"', 'enable-oslogin               = "FALSE"\n    tee-env-LEAK                 = "yes"')),
    ):
        fake_root = tmp_path / sub.split('/')[-1].split('.')[0]
        for tf_rel in audit._TEEGEN_LAUNCH_POLICY_FILES:
            dst = fake_root / tf_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            content = (root / tf_rel).read_text(encoding='utf-8')
            dst.write_text(mutator(content) if tf_rel == sub else content, encoding='utf-8')
        bad_report = audit.Report()
        audit.check_teegen_launch_policy(fake_root, bad_report)
        assert bad_report.code == 4, bad_report.findings
        assert any(f['rule_id'] == 'teegen_launch_policy' and f['status'] == 'violation' for f in bad_report.findings)

    # Missing either live stack file must fail closed (incomplete, code 5) instead of silently passing.
    missing_root = tmp_path / 'missing_tf'
    only_one = missing_root / audit._TEEGEN_LAUNCH_POLICY_FILES[0]
    only_one.parent.mkdir(parents=True, exist_ok=True)
    only_one.write_text((root / audit._TEEGEN_LAUNCH_POLICY_FILES[0]).read_text(encoding='utf-8'), encoding='utf-8')
    incomplete_report = audit.Report()
    audit.check_teegen_launch_policy(missing_root, incomplete_report)
    assert incomplete_report.code == 5, incomplete_report.findings
    assert any(f['rule_id'] == 'teegen_launch_policy' and f['status'] == 'incomplete' for f in incomplete_report.findings)
