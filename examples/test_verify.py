#!/usr/bin/env python3
"""Negative tests for the independent verifier.

Every case mutates the *serialized* token — the bytes as committed — rather than
any intermediate value of the generator, then asserts that `verify.py` rejects
it. A test that passes here means the mutation was actually detected on the wire.

    python -m unittest discover -s examples -p 'test_*.py'
"""
import base64
import copy
import json
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import verify
from verify import VerificationError

EXAMPLE = Path(__file__).resolve().parent / '01'


def b64u(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def b64u_json(obj):
    return b64u(json.dumps(obj, sort_keys=True, separators=(',', ':')).encode())


def load(name):
    return verify.read_token(EXAMPLE / name)


def anchors():
    return verify.load_trust_anchors(EXAMPLE)


def split_components(serialized):
    """Return (groups, had_trailing_tilde) over the raw serialization."""
    parts = serialized.split('~')
    trailing = parts[-1] == ''
    if trailing:
        parts = parts[:-1]
    groups, current = [], []
    for part in parts:
        if part == '':
            groups.append(current)
            current = []
        else:
            current.append(part)
    groups.append(current)
    return groups, trailing


def join_components(groups, trailing):
    body = '~~'.join('~'.join(group) for group in groups)
    return body + '~' if trailing else body


def rewrite_payload(jwt, mutate):
    """Replace a JWT's payload, leaving header and signature untouched."""
    header, payload, signature = jwt.split('.')
    decoded = json.loads(verify.b64u_decode(payload))
    mutate(decoded)
    return f'{header}.{b64u_json(decoded)}.{signature}'


def rewrite_header(jwt, mutate):
    header, payload, signature = jwt.split('.')
    decoded = json.loads(verify.b64u_decode(header))
    mutate(decoded)
    return f'{b64u_json(decoded)}.{payload}.{signature}'


class VerifierNegativeTests(unittest.TestCase):

    def assert_rejected(self, serialized, name='mutated', **kwargs):
        with self.assertRaises(VerificationError) as caught:
            verify.verify_chain(serialized, anchors(), name, **kwargs)
        return str(caught.exception)

    # --- baseline ----------------------------------------------------------

    def test_unmodified_examples_verify(self):
        verify.verify_examples(EXAMPLE)

    # --- sd_hash -----------------------------------------------------------

    def test_tampered_sd_hash_is_rejected(self):
        # Signature verification precedes the semantic checks, so editing a signed
        # claim is caught as a signature failure. The property under test is that
        # the mutation is rejected at all; see test_recomputed_sd_hash_detects_* for
        # the binding logic itself.
        groups, trailing = split_components(load('presentation_payment.txt'))
        groups[1][0] = rewrite_payload(
            groups[1][0], lambda p: p.__setitem__('sd_hash', 'A' * 43))
        self.assert_rejected(join_components(groups, trailing))

    def test_recomputed_sd_hash_detects_a_changed_predecessor(self):
        """The binding digest is recomputed from the wire bytes, not trusted."""
        groups, _ = split_components(load('presentation_payment.txt'))
        declared = json.loads(verify.b64u_decode(groups[1][0].split('.')[1]))['sd_hash']
        recomputed = verify.sha256_b64u(verify.serialize_group(groups[0]).encode('ascii'))
        self.assertEqual(declared, recomputed)
        # Dropping the predecessor's disclosure changes the digest input.
        self.assertNotEqual(
            declared,
            verify.sha256_b64u(verify.serialize_group(groups[0][:1]).encode('ascii')))

    def test_dropping_a_disclosure_breaks_sd_hash(self):
        """sd_hash covers the preceding component *and* its disclosures."""
        groups, trailing = split_components(load('presentation_payment.txt'))
        del groups[0][1]  # remove the Issuer-signed JWT's only disclosure
        message = self.assert_rejected(join_components(groups, trailing))
        self.assertIn('sd_hash', message)

    def test_cross_verifier_chain_does_not_verify(self):
        """Swapping in the other Verifier's serialization breaks sd_hash.

        The failure is of the binding to the preceding component, not of an
        audience check: aud is what names a recipient.
        """
        payment, trailing = split_components(load('presentation_payment.txt'))
        checkout, _ = split_components(load('presentation_checkout.txt'))
        swapped = [payment[0], checkout[1], payment[2]]
        message = self.assert_rejected(join_components(swapped, trailing))
        self.assertIn('sd_hash', message)

    # --- disclosures -------------------------------------------------------

    def test_tampered_disclosure_value_is_rejected(self):
        groups, trailing = split_components(load('dsd_jwt_delegation.txt'))
        contents = json.loads(verify.b64u_decode(groups[1][2]))
        contents[2]['payment_amount']['max_amount'] = 999999999
        groups[1][2] = b64u_json(contents)
        message = self.assert_rejected(join_components(groups, trailing))
        self.assertIn('_sd', message)

    def test_bare_digest_in_delegate_payload_is_rejected(self):
        """RFC 9901 array elements must be {"...": digest}, not a bare string."""
        groups, trailing = split_components(load('presentation_payment.txt'))
        groups[1][0] = rewrite_payload(
            groups[1][0],
            lambda p: p.__setitem__('delegate_payload', [p['delegate_payload'][0]['...']]))
        self.assert_rejected(join_components(groups, trailing))

    def test_array_element_digest_requires_the_wrapped_form(self):
        """The Array Disclosure form check, exercised directly."""
        digest = 'GTgqFhPvdMtsx_CZJWNMwBboCrY-BllDnw9sFPQWsLE'
        self.assertEqual(verify.array_element_digest({'...': digest}, 'entry'), digest)
        for bad in (digest, [digest], {'digest': digest}, {'...': digest, 'extra': 1}, {'...': 1}):
            with self.assertRaises(VerificationError):
                verify.array_element_digest(bad, 'entry')

    def test_committed_examples_use_the_wrapped_form(self):
        payload = json.loads((EXAMPLE / 'kb_sd_jwt_payload.json').read_text())
        for entry in payload['delegate_payload']:
            self.assertEqual(list(entry), ['...'])

    def test_swapped_mandate_disclosures_are_rejected(self):
        """Attaching the other Verifier's disclosure must not verify."""
        payment, trailing = split_components(load('presentation_payment.txt'))
        checkout, _ = split_components(load('presentation_checkout.txt'))
        payment[1][2] = checkout[1][2]  # payment mandate -> checkout mandate
        message = self.assert_rejected(join_components(payment, trailing))
        self.assertIn('sd_hash', message)

    def test_selective_disclosure_separation_is_enforced(self):
        """Both mandates disclosed to one Verifier must be caught by the suite check."""
        payment = verify.verify_chain(
            load('dsd_jwt_delegation.txt'), anchors(), 'delegation')
        checkout = verify.verify_chain(
            load('presentation_checkout.txt'), anchors(), 'checkout presentation')
        with self.assertRaises(VerificationError) as caught:
            verify.verify_selective_disclosure(payment, checkout)
        self.assertIn('discloses', str(caught.exception))

    # --- signatures and headers -------------------------------------------

    def test_tampered_signature_is_rejected(self):
        groups, trailing = split_components(load('presentation_payment.txt'))
        header, payload, signature = groups[0][0].split('.')
        raw = bytearray(verify.b64u_decode(signature))
        raw[0] ^= 0xFF
        groups[0][0] = f'{header}.{payload}.{b64u(bytes(raw))}'
        message = self.assert_rejected(join_components(groups, trailing))
        self.assertIn('signature does not verify', message)

    def test_tampered_payload_invalidates_signature(self):
        groups, trailing = split_components(load('presentation_payment.txt'))
        groups[0][0] = rewrite_payload(
            groups[0][0], lambda p: p.__setitem__('sub', 'user-99'))
        message = self.assert_rejected(join_components(groups, trailing))
        self.assertIn('signature does not verify', message)

    def test_wrong_typ_is_rejected(self):
        groups, trailing = split_components(load('presentation_payment.txt'))
        groups[1][0] = rewrite_header(
            groups[1][0], lambda h: h.__setitem__('typ', 'kb+sd-jwt'))
        self.assert_rejected(join_components(groups, trailing))

    def test_typ_values_match_the_chain_position(self):
        """Each position carries the typ the draft requires for it."""
        result = verify.verify_chain(
            load('presentation_payment.txt'), anchors(), 'payment presentation')
        self.assertEqual([layer['typ'] for layer in result['layers']],
                         ['sd+jwt', 'kb-sd-jwt+kb', 'kb+sd-jwt'])
        delegation = verify.verify_chain(
            load('dsd_jwt_delegation.txt'), anchors(), 'delegation')
        self.assertEqual([layer['typ'] for layer in delegation['layers']],
                         ['sd+jwt', 'kb-sd-jwt+kb'])

    def test_unsecured_alg_is_rejected(self):
        groups, trailing = split_components(load('presentation_payment.txt'))
        groups[0][0] = rewrite_header(
            groups[0][0], lambda h: h.__setitem__('alg', 'none'))
        message = self.assert_rejected(join_components(groups, trailing))
        self.assertIn('expected ES256', message)

    # --- delegation binding ------------------------------------------------

    def test_mismatched_cnf_breaks_the_chain(self):
        """Replacing cnf with another key must stop the next layer verifying."""
        groups, trailing = split_components(load('presentation_payment.txt'))
        other = anchors()['merchant-key-1']
        groups[1][0] = rewrite_payload(
            groups[1][0], lambda p: p.__setitem__('cnf', {'jwk': other}))
        message = self.assert_rejected(join_components(groups, trailing))
        # The L2 signature breaks first; either failure proves the binding holds.
        self.assertTrue('signature does not verify' in message or 'sd_hash' in message, message)

    def test_kb_sd_jwt_kb_without_cnf_is_rejected(self):
        groups, trailing = split_components(load('dsd_jwt_delegation.txt'))
        groups[1][0] = rewrite_payload(groups[1][0], lambda p: p.pop('cnf'))
        message = self.assert_rejected(join_components(groups, trailing))
        self.assertTrue('cnf' in message or 'signature does not verify' in message, message)

    def test_unexpected_audience_is_rejected_by_the_sample_check(self):
        """The aud script belongs to this example, not to the draft.

        verify_chain no longer takes expected audiences: a Verifier must not
        require a past delegation step's aud to name anyone in particular. The
        example's own expectations are checked separately.
        """
        result = verify.verify_chain(
            load('presentation_payment.txt'), anchors(), 'payment presentation')
        with self.assertRaises(VerificationError) as caught:
            verify.verify_sample_audiences(
                result,
                ['https://agent.example.test', 'https://attacker.example.test'],
                'payment presentation')
        self.assertIn('aud', str(caught.exception))

    def test_expired_component_is_rejected(self):
        groups, trailing = split_components(load('presentation_payment.txt'))
        groups[1][0] = rewrite_payload(
            groups[1][0], lambda p: p.__setitem__('exp', verify.EVALUATION_TIME - 1))
        message = self.assert_rejected(join_components(groups, trailing))
        self.assertTrue('validity window' in message or 'signature does not verify' in message,
                        message)

    # --- serialization structure -------------------------------------------

    def test_missing_chain_boundary_is_rejected(self):
        """Collapsing "~~" to "~" removes the empty component the format requires."""
        self.assert_rejected(load('presentation_payment.txt').replace('~~', '~', 1))

    def test_parse_components_groups_on_the_empty_component(self):
        groups, kind = verify.parse_components(load('presentation_payment.txt'), 'payment')
        self.assertEqual(kind, 'dSD-JWT')
        self.assertEqual([len(group) for group in groups], [2, 3, 2])
        # Collapsing the boundary merges two components into one group.
        merged, _ = verify.parse_components(
            load('presentation_payment.txt').replace('~~', '~', 1), 'merged')
        self.assertEqual(len(merged), 2)

    def test_triple_tilde_is_rejected(self):
        message = self.assert_rejected(load('presentation_payment.txt').replace('~~', '~~~', 1))
        self.assertIn('more than one empty component', message)

    def test_truncated_chain_is_rejected(self):
        groups, trailing = split_components(load('presentation_payment.txt'))
        message = self.assert_rejected(join_components(groups[:1], trailing))
        self.assertIn('fewer than two components', message)

    def test_dsd_jwt_kb_is_distinguished_from_dsd_jwt(self):
        """Dropping the trailing tilde reclassifies the token, which must not pass silently."""
        serialized = load('presentation_payment.txt')
        self.assertTrue(serialized.endswith('~'))
        result = verify.verify_chain(serialized, anchors(), 'payment presentation')
        self.assertEqual(result['kind'], 'dSD-JWT')
        stripped = serialized[:-1]
        self.assertEqual(
            verify.parse_components(stripped, 'stripped')[1], 'dSD-JWT+KB')

    # --- application constraints -------------------------------------------

    def test_payment_over_delegated_maximum_is_rejected(self):
        delegation = verify.verify_chain(load('dsd_jwt_delegation.txt'), anchors(), 'delegation')
        payment = verify.verify_chain(
            load('presentation_payment.txt'), anchors(), 'payment presentation')
        checkout = verify.verify_chain(
            load('presentation_checkout.txt'), anchors(), 'checkout presentation')
        inflated = copy.deepcopy(payment)
        inflated['layers'][-1]['delegate_payload']['payment_amount']['amount'] = 10 ** 9
        with self.assertRaises(VerificationError) as caught:
            verify.verify_application_constraints(delegation, inflated, checkout, anchors())
        self.assertIn('exceeds the delegated maximum', str(caught.exception))

    def test_unpermitted_sku_is_rejected(self):
        delegation = verify.verify_chain(load('dsd_jwt_delegation.txt'), anchors(), 'delegation')
        payment = verify.verify_chain(
            load('presentation_payment.txt'), anchors(), 'payment presentation')
        checkout = verify.verify_chain(
            load('presentation_checkout.txt'), anchors(), 'checkout presentation')
        altered = copy.deepcopy(checkout)
        altered['layers'][-1]['delegate_payload']['line_items'][0]['sku'] = 'SKU-NOT-ALLOWED'
        with self.assertRaises(VerificationError) as caught:
            verify.verify_application_constraints(delegation, payment, altered, anchors())
        self.assertIn('allowed_items', str(caught.exception))


# --- synthetic chains ------------------------------------------------------
# Some requirements can only be exercised by a token that is correctly signed
# and still violates them. Editing a committed token fails signature
# verification first, which would prove nothing about the rule under test, so
# the cases below build their own chain with test-only keys. These keys exist
# only in this file; `verify.py` still reads nothing from the generator.

CHAIN_KEYS = {
    name: ec.derive_private_key(seed, ec.SECP256R1())
    for name, seed in (
        ('issuer', 2001), ('holder', 2002), ('agent', 2003),
        ('second_delegate', 2004), ('other', 2005),
    )
}

NOW = verify.EVALUATION_TIME
YEAR = 31536000


def test_jwk(name):
    numbers = CHAIN_KEYS[name].public_key().public_numbers()
    return {'kty': 'EC', 'crv': 'P-256',
            'x': b64u(numbers.x.to_bytes(32, 'big')),
            'y': b64u(numbers.y.to_bytes(32, 'big'))}


def test_sign(header, payload, key_name):
    signing_input = f'{b64u_json(header)}.{b64u_json(payload)}'
    der = CHAIN_KEYS[key_name].sign(
        signing_input.encode('ascii'),
        ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    signature = b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))
    return f'{signing_input}.{signature}'


def test_disclosure(salt, name, value):
    encoded = b64u_json([salt, name, value])
    return encoded, verify.sha256_b64u(encoded.encode('ascii'))


def test_array_disclosure(salt, value):
    encoded = b64u_json([salt, value])
    return encoded, verify.sha256_b64u(encoded.encode('ascii'))


def make_chain(sd_jwt=None, steps=None, trailing_tilde=True):
    """Build a signed dSD-JWT and the trust anchors to verify it with.

    `sd_jwt` overrides claims of the initial SD-JWT; `None` removes a claim.
    `steps` is one dict per KB-SD-JWT, each of which may set `typ`, temporal
    claims, `aud`, `nonce`, the `cnf` key name, claims disclosed at the top
    level of the KB-SD-JWT payload, and claims disclosed inside the Delegate
    Payload.
    """
    if steps is None:
        steps = [{}]

    sd_jwt = dict(sd_jwt or {})
    # Claims the Issuer makes selectively disclosable, and those of them the
    # Holder withholds when presenting. RFC 9901 section 9.7 says exp and nbf
    # should not be disclosable; these let the tests show what happens when an
    # Issuer does it anyway.
    disclose = sd_jwt.pop('disclose', {})
    withhold = set(sd_jwt.pop('withhold', ()))

    sd_claims = {
        'iss': 'https://issuer.test', 'sub': 'user-1', 'iat': NOW, 'exp': NOW + YEAR,
        'vct': 'https://example.test/credentials/card',
        'cnf': {'jwk': test_jwk('holder')}, '_sd_alg': 'sha-256', '_sd': [],
    }
    for name, value in sd_jwt.items():
        if value is None:
            sd_claims.pop(name, None)
        else:
            sd_claims[name] = value

    issuer_disclosures = []
    for name, value in disclose.items():
        encoded, digest = test_disclosure(f'salt-sd-{name}', name, value)
        sd_claims['_sd'].append(digest)
        if name not in withhold:
            issuer_disclosures.append(encoded)

    groups = [[test_sign({'alg': 'ES256', 'typ': 'sd+jwt', 'kid': 'issuer-key-1'},
                         sd_claims, 'issuer')] + issuer_disclosures]

    signer = 'holder'
    for index, step in enumerate(steps):
        is_final = index == len(steps) - 1
        cnf_key = step.get('cnf_key', None if is_final else 'agent')
        typ = step.get('typ', 'kb+sd-jwt' if (is_final and cnf_key is None)
                       else 'kb-sd-jwt+kb')

        # Claims disclosed inside the Delegate Payload: ordinary application
        # content, including names that collide with the security claims.
        delegate_sd, delegate_disclosures = [], []
        for name, value in step.get('delegate_claims', {}).items():
            encoded, digest = test_disclosure(f'salt-dp-{index}-{name}', name, value)
            delegate_sd.append(digest)
            delegate_disclosures.append(encoded)

        delegate_payload = {'vct': 'https://example.test/delegation', '_sd': delegate_sd}
        dp_encoded, dp_digest = test_array_disclosure(f'salt-dp-{index}', delegate_payload)

        # Claims disclosed at the top level of the KB-SD-JWT payload.
        top_sd, top_disclosures = [], []
        for name, value in step.get('top_level_claims', {}).items():
            encoded, digest = test_disclosure(f'salt-top-{index}-{name}', name, value)
            top_sd.append(digest)
            top_disclosures.append(encoded)

        payload = {
            'iat': step.get('iat', NOW),
            'exp': step.get('exp', NOW + 3600),
            'aud': step.get('aud', f'https://delegate-{index}.test'),
            'nonce': step.get('nonce', f'nonce-{index}'),
            'sd_hash': verify.sha256_b64u(verify.serialize_group(groups[-1]).encode('ascii')),
            '_sd_alg': 'sha-256',
            'delegate_payload': [{'...': dp_digest}],
        }
        if 'nbf' in step:
            payload['nbf'] = step['nbf']
        if cnf_key is not None:
            payload['cnf'] = {'jwk': test_jwk(cnf_key)}
        if top_sd:
            payload['_sd'] = top_sd
        for name in step.get('omit', ()):
            payload.pop(name, None)
        payload.update(step.get('extra', {}))

        jwt = test_sign({'alg': 'ES256', 'typ': typ, 'kid': f'key-{index}'}, payload, signer)
        groups.append([jwt, dp_encoded] + delegate_disclosures + top_disclosures)
        signer = cnf_key or signer

    serialized = '~~'.join('~'.join(group) for group in groups)
    return (serialized + '~' if trailing_tilde else serialized), {'issuer-key-1': test_jwk('issuer')}


class ValidityPeriodTests(unittest.TestCase):
    """The draft's Validity Period rules, on correctly signed tokens."""

    def accept(self, *args, **kwargs):
        serialized, anchors_ = make_chain(*args, **kwargs)
        return verify.verify_chain(serialized, anchors_, 'synthetic')

    def reject(self, *args, **kwargs):
        serialized, anchors_ = make_chain(*args, **kwargs)
        with self.assertRaises(VerificationError) as caught:
            verify.verify_chain(serialized, anchors_, 'synthetic')
        message = str(caught.exception)
        self.assertNotIn('signature does not verify', message,
                         'the token must be rejected for the rule under test, '
                         'not for a broken signature')
        return message

    def test_baseline_synthetic_chain_verifies(self):
        result = self.accept()
        self.assertEqual(result['kind'], 'dSD-JWT')
        self.assertEqual(len(result['layers']), 2)

    def test_kb_sd_jwt_without_exp_is_rejected(self):
        message = self.reject(steps=[{'omit': ['exp']}])
        self.assertIn('exp is REQUIRED', message)

    def test_later_exp_than_a_preceding_exp_is_rejected(self):
        message = self.reject(
            sd_jwt={'exp': NOW + 3600},
            steps=[{'exp': NOW + 7200}])
        self.assertIn('widen', message)

    def test_exp_before_the_evaluation_time_is_rejected(self):
        message = self.reject(steps=[{'exp': NOW - 1}])
        self.assertIn('expired', message)

    def test_exp_equal_to_the_evaluation_time_is_rejected(self):
        """exp is an upper bound the evaluation time must be strictly below."""
        message = self.reject(steps=[{'exp': NOW}])
        self.assertIn('expired', message)

    def test_nbf_after_the_evaluation_time_is_rejected(self):
        message = self.reject(steps=[{'nbf': NOW + 1}])
        self.assertIn('not yet valid', message)

    def test_nbf_equal_to_the_evaluation_time_is_accepted(self):
        """nbf is inclusive: the component is valid from nbf onward."""
        result = self.accept(steps=[{'nbf': NOW}])
        self.assertEqual(result['layers'][-1]['payload']['nbf'], NOW)

    def test_earlier_nbf_than_a_preceding_nbf_is_rejected(self):
        message = self.reject(
            sd_jwt={'nbf': NOW - 100},
            steps=[{'nbf': NOW - 200}])
        self.assertIn('widen', message)

    def test_a_future_preceding_nbf_is_not_escaped_by_omitting_nbf(self):
        """A KB-SD-JWT without nbf stays bound by every preceding nbf."""
        message = self.reject(sd_jwt={'nbf': NOW + 60}, steps=[{}])
        self.assertIn('not yet valid', message)

    def test_a_valid_preceding_nbf_with_nbf_omitted_is_accepted(self):
        result = self.accept(sd_jwt={'nbf': NOW - 60}, steps=[{}])
        self.assertNotIn('nbf', result['layers'][-1]['payload'])

    def test_initial_sd_jwt_without_exp_is_accepted(self):
        """Only KB-SD-JWTs must carry exp; the initial SD-JWT need not."""
        result = self.accept(sd_jwt={'exp': None}, steps=[{'exp': NOW + 3600}])
        self.assertNotIn('exp', result['layers'][0]['payload'])

    # --- the rules in isolation --------------------------------------------

    def test_inherited_nbf_bound_rejects_a_component_without_nbf(self):
        """The inheritance rule on its own, independent of chain assembly."""
        with self.assertRaises(VerificationError) as caught:
            verify.check_validity_period(
                {'exp': NOW + 10}, 'component', (None, NOW + 60), require_exp=True)
        self.assertIn('a preceding nbf', str(caught.exception))

    def test_bounds_returned_are_the_tightest_so_far(self):
        bounds = verify.check_validity_period(
            {'exp': NOW + 100, 'nbf': NOW - 100}, 'first', (None, None), require_exp=True)
        self.assertEqual(bounds, (NOW + 100, NOW - 100))
        bounds = verify.check_validity_period(
            {'exp': NOW + 50, 'nbf': NOW - 50}, 'second', bounds, require_exp=True)
        self.assertEqual(bounds, (NOW + 50, NOW - 50))

    def test_iat_is_not_treated_as_the_start_of_validity(self):
        """A delegation created in the future is not rejected on iat alone.

        iat records when the step was created. The draft forbids a Verifier
        from applying the RFC 9901 creation-time window to it, so only exp and
        nbf bound the window.
        """
        verify.check_validity_period(
            {'iat': NOW + 10_000, 'exp': NOW + 20_000}, 'component', (None, None),
            require_exp=True)

    # --- NumericDate -------------------------------------------------------

    def test_a_present_but_malformed_temporal_claim_is_rejected(self):
        """RFC 7519 makes a NumericDate a JSON number; anything else is malformed."""
        for name in ('exp', 'nbf', 'iat'):
            for value in ('soon', None, True, False, [], {}, '1793602800'):
                with self.subTest(claim=name, value=value):
                    with self.assertRaises(VerificationError) as caught:
                        verify.numeric_date({name: value}, name, 'component')
                    self.assertIn('NumericDate', str(caught.exception))

    def test_an_absent_temporal_claim_is_not_an_error(self):
        """Absent and null are different: only the latter is malformed."""
        self.assertIsNone(verify.numeric_date({}, 'exp', 'component'))
        with self.assertRaises(VerificationError):
            verify.numeric_date({'exp': None}, 'exp', 'component')

    def test_a_non_integer_numeric_date_is_accepted(self):
        """RFC 7519 allows a non-integer NumericDate."""
        self.assertEqual(verify.numeric_date({'exp': 1793602800.5}, 'exp', 'x'), 1793602800.5)

    def test_a_non_finite_numeric_date_is_rejected(self):
        for value in (float('inf'), float('-inf'), float('nan')):
            with self.subTest(value=value):
                with self.assertRaises(VerificationError) as caught:
                    verify.numeric_date({'exp': value}, 'exp', 'component')
                self.assertIn('finite', str(caught.exception))

    def test_a_malformed_exp_is_rejected_on_the_wire(self):
        message = self.reject(steps=[{'extra': {'exp': 'soon'}}])
        self.assertIn('NumericDate', message)

    def test_a_null_exp_is_not_read_as_an_absent_exp(self):
        """`exp: null` is present and malformed, not missing."""
        message = self.reject(steps=[{'extra': {'exp': None}}])
        self.assertIn('NumericDate', message)

    def test_a_malformed_nbf_is_rejected_on_the_wire(self):
        message = self.reject(steps=[{'extra': {'nbf': 'later'}}])
        self.assertIn('NumericDate', message)

    def test_a_malformed_iat_is_rejected_without_judging_its_freshness(self):
        """A type check on iat is not a freshness check."""
        message = self.reject(steps=[{'extra': {'iat': 'yesterday'}}])
        self.assertIn('NumericDate', message)
        self.assertNotIn('transaction', message)

    def test_a_null_iat_is_rejected(self):
        message = self.reject(steps=[{'extra': {'iat': None}}])
        self.assertIn('NumericDate', message)

    def test_check_temporal_claim_types_does_not_judge_values(self):
        """Well-formed but long-expired values pass the type check."""
        verify.check_temporal_claim_types(
            {'iat': 1, 'exp': 2, 'nbf': 0}, 'component', require_iat=True)

    # --- validity from the initial SD-JWT's Disclosures ---------------------

    def test_a_disclosed_expired_exp_on_the_initial_sd_jwt_is_rejected(self):
        """A bound that arrives through a Disclosure still binds."""
        message = self.reject(
            sd_jwt={'exp': None, 'disclose': {'exp': NOW - 1}},
            steps=[{'exp': NOW + 10}])
        self.assertIn('expired', message)

    def test_a_disclosed_future_nbf_on_the_initial_sd_jwt_is_rejected(self):
        message = self.reject(sd_jwt={'exp': None, 'disclose': {'nbf': NOW + 60}})
        self.assertIn('not yet valid', message)

    def test_a_disclosed_exp_narrows_the_bound_for_later_components(self):
        message = self.reject(
            sd_jwt={'exp': None, 'disclose': {'exp': NOW + 10}},
            steps=[{'exp': NOW + 3600}])
        self.assertIn('widen', message)

    def test_a_disclosed_valid_exp_on_the_initial_sd_jwt_is_accepted(self):
        result = self.accept(
            sd_jwt={'exp': None, 'disclose': {'exp': NOW + 3600}},
            steps=[{'exp': NOW + 600}])
        self.assertEqual(result['layers'][0]['disclosed_claims']['exp'], NOW + 3600)
        self.assertEqual(result['layers'][0]['effective_payload']['exp'], NOW + 3600)

    def test_exp_both_signed_and_disclosed_is_rejected(self):
        message = self.reject(
            sd_jwt={'exp': NOW + 3600, 'disclose': {'exp': NOW + 7200}},
            steps=[{'exp': NOW + 600}])
        self.assertIn('both in the payload and in a Disclosure', message)

    def test_an_undisclosed_exp_imposes_no_bound(self):
        """Withholding the Disclosure is why RFC 9901 section 9.7 exists."""
        result = self.accept(
            sd_jwt={'exp': None, 'disclose': {'exp': NOW + 10}, 'withhold': ['exp']},
            steps=[{'exp': NOW + 3600}])
        self.assertNotIn('exp', result['layers'][0]['effective_payload'])


class SecurityClaimDisclosureTests(unittest.TestCase):
    """Security claims belong in the base payload, never behind a Disclosure."""

    def test_security_claim_disclosed_at_the_top_level_is_rejected(self):
        serialized, anchors_ = make_chain(steps=[{'top_level_claims': {'aud': 'https://x.test'}}])
        with self.assertRaises(VerificationError) as caught:
            verify.verify_chain(serialized, anchors_, 'synthetic')
        message = str(caught.exception)
        self.assertIn('security claim', message)
        self.assertNotIn('signature does not verify', message)

    def test_every_security_claim_is_covered(self):
        for claim in sorted(verify.SECURITY_CLAIMS):
            with self.subTest(claim=claim):
                serialized, anchors_ = make_chain(
                    steps=[{'top_level_claims': {claim: 'disclosed'}}])
                with self.assertRaises(VerificationError) as caught:
                    verify.verify_chain(serialized, anchors_, 'synthetic')
                self.assertIn('security claim', str(caught.exception))

    def test_an_application_claim_of_the_same_name_inside_the_delegate_payload_is_accepted(self):
        """Claims inside the Delegate Payload are application content."""
        serialized, anchors_ = make_chain(
            steps=[{'delegate_claims': {'exp': 'application value', 'aud': 'application value'}}])
        result = verify.verify_chain(serialized, anchors_, 'synthetic')
        self.assertEqual(result['layers'][-1]['disclosed_claims'],
                         {'exp': 'application value', 'aud': 'application value'})

    def test_an_ordinary_top_level_disclosure_is_not_forbidden(self):
        """Only the security claims are barred from being disclosable."""
        serialized, anchors_ = make_chain(
            steps=[{'top_level_claims': {'purpose': 'demonstration'}}])
        result = verify.verify_chain(serialized, anchors_, 'synthetic')
        self.assertEqual(result['layers'][-1]['disclosed_top_level_claims'],
                         {'purpose': 'demonstration'})

    def test_a_disclosure_committed_to_nowhere_is_rejected(self):
        serialized, anchors_ = make_chain()
        stray, _ = test_disclosure('stray-salt', 'stray', 'value')
        with self.assertRaises(VerificationError) as caught:
            verify.verify_chain(serialized[:-1] + '~' + stray + '~', anchors_, 'synthetic')
        self.assertIn('in no _sd array', str(caught.exception))

    def test_committed_kb_payloads_have_no_top_level_sd(self):
        """The shipped samples keep every security claim in the base payload."""
        for name in ('kb_sd_jwt_payload.json', 'presentation_payment_kb_payload.json'):
            payload = json.loads((EXAMPLE / name).read_text())
            self.assertNotIn('_sd', payload, name)
            self.assertIn('exp', payload, name)


class DelegateHolderTests(unittest.TestCase):
    """The checks a Delegate Holder makes that a Verifier must not."""

    def receipt(self, serialized, anchors_, **overrides):
        kwargs = {
            'expected_aud': 'https://delegate-0.test',
            'expected_nonce': 'nonce-0',
            'expected_cnf_jwk': test_jwk('agent'),
        }
        kwargs.update(overrides)
        return verify.verify_delegation_receipt(serialized, anchors_, 'delegation', **kwargs)

    def test_a_matching_delegation_is_accepted(self):
        serialized, anchors_ = make_chain()
        result = self.receipt(serialized, anchors_)
        self.assertEqual(len(result['layers']), 2)

    def test_a_nonce_other_than_the_issued_challenge_is_rejected(self):
        serialized, anchors_ = make_chain(steps=[{'nonce': 'some-other-challenge'}])
        with self.assertRaises(VerificationError) as caught:
            self.receipt(serialized, anchors_)
        message = str(caught.exception)
        self.assertIn('challenge', message)
        self.assertNotIn('signature does not verify', message)

    def test_an_aud_naming_someone_else_is_rejected(self):
        serialized, anchors_ = make_chain(steps=[{'aud': 'https://someone-else.test'}])
        with self.assertRaises(VerificationError) as caught:
            self.receipt(serialized, anchors_)
        self.assertIn('this Delegate Holder is', str(caught.exception))

    def test_a_cnf_naming_another_key_is_rejected(self):
        serialized, anchors_ = make_chain(steps=[{'cnf_key': 'other'}])
        with self.assertRaises(VerificationError) as caught:
            self.receipt(serialized, anchors_)
        self.assertIn('cnf', str(caught.exception))

    def test_an_iat_far_from_the_transaction_is_rejected(self):
        serialized, anchors_ = make_chain(
            steps=[{'iat': NOW - 10 * verify.DELEGATION_IAT_LEEWAY}])
        with self.assertRaises(VerificationError) as caught:
            self.receipt(serialized, anchors_)
        self.assertIn('delegation transaction', str(caught.exception))

    def test_a_dsd_jwt_kb_is_rejected(self):
        """The final KB-JWT is not verified by these steps, so refuse it."""
        serialized, anchors_ = make_chain(trailing_tilde=False)
        with self.assertRaises(VerificationError) as caught:
            self.receipt(serialized, anchors_)
        self.assertIn('dSD-JWT+KB', str(caught.exception))

    def test_more_than_one_delegate_payload_element_is_allowed(self):
        """A Delegate Holder MAY see several disclosed elements."""
        serialized, anchors_ = make_chain()
        groups, trailing = split_components(serialized)
        payload = json.loads(verify.b64u_decode(groups[1][0].split('.')[1]))
        extra, extra_digest = test_array_disclosure(
            'salt-extra', {'vct': 'https://example.test/delegation', '_sd': []})
        payload['delegate_payload'].append({'...': extra_digest})
        groups[1][0] = test_sign(
            json.loads(verify.b64u_decode(groups[1][0].split('.')[0])), payload, 'holder')
        groups[1].append(extra)
        rebuilt = join_components(groups, trailing)

        result = self.receipt(rebuilt, anchors_)
        self.assertEqual(len(result['layers'][-1]['delegate_payloads']), 2)

        # A Verifier requires exactly one.
        with self.assertRaises(VerificationError) as caught:
            verify.verify_chain(rebuilt, anchors_, 'as a Verifier')
        self.assertIn('expected exactly one', str(caught.exception))

    def test_the_committed_delegation_passes_the_delegate_holder_checks(self):
        verify.verify_delegation_receipt(
            load('dsd_jwt_delegation.txt'), anchors(), 'delegation',
            expected_aud='https://agent.example.test',
            expected_nonce='holder-nonce-demo',
            expected_cnf_jwk=anchors()['agent-key-1'])


class VerifierRoleTests(unittest.TestCase):
    """What a Verifier must not require of a past delegation step."""

    def test_a_past_steps_aud_need_not_name_the_verifier(self):
        serialized, anchors_ = make_chain(steps=[
            {'aud': 'https://delegate.test', 'cnf_key': 'agent'},
            {'aud': 'https://verifier.test'},
        ])
        result = verify.verify_chain(serialized, anchors_, 'synthetic')
        self.assertEqual(result['layers'][1]['payload']['aud'], 'https://delegate.test')
        self.assertEqual(result['layers'][2]['payload']['aud'], 'https://verifier.test')

    def test_a_past_steps_old_iat_is_accepted_while_within_the_validity_period(self):
        serialized, anchors_ = make_chain(steps=[
            {'iat': NOW - 100_000, 'exp': NOW + 3600, 'cnf_key': 'agent'},
            {'iat': NOW, 'exp': NOW + 3600},
        ])
        result = verify.verify_chain(serialized, anchors_, 'synthetic')
        self.assertEqual(result['layers'][1]['payload']['iat'], NOW - 100_000)

    def test_a_past_steps_nonce_need_not_be_the_verifiers_challenge(self):
        serialized, anchors_ = make_chain(steps=[
            {'nonce': 'a-challenge-from-the-delegate', 'cnf_key': 'agent'},
            {'nonce': 'the-verifier-challenge'},
        ])
        verify.verify_chain(serialized, anchors_, 'synthetic')

    def test_verify_chain_refuses_a_dsd_jwt_kb(self):
        """Unsupported here; it must not be reported as verified."""
        serialized, anchors_ = make_chain(trailing_tilde=False)
        with self.assertRaises(VerificationError) as caught:
            verify.verify_chain(serialized, anchors_, 'synthetic')
        self.assertIn('final KB-JWT', str(caught.exception))


if __name__ == '__main__':
    unittest.main()
