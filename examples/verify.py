#!/usr/bin/env python3
"""Independent verifier for the committed dSD-JWT examples.

This module deliberately shares nothing with `generate.py`: it imports none of
its code, reads none of its variables, and never reconstructs a token from the
generation algorithm. It reads the serialized tokens from disk, reparses them
from the wire form, and recomputes every digest itself. A serialization bug on
the generation side is therefore not mirrored here.

Trust anchors are the public keys a party would have to know out of band: the
Issuer, the merchant for the application-level check, and the Delegate Holder's
own key for the checks only it can make. Every other key in the chain is reached
through a `cnf` claim of the preceding component.

This is a verifier for these examples, not a general RFC 9901 implementation.
It covers the paths the samples exercise — ES256, SHA-256, dSD-JWT — and refuses
anything else rather than reporting an unchecked presentation as verified.
Notably it does not process a dSD-JWT+KB's final KB-JWT.

It distinguishes two roles, as the draft does:

* A Verifier checks the chain. It must not require `aud` or `nonce` of a past
  delegation step to name itself, and must not apply a creation-time window to
  that step's `iat`.
* A Delegate Holder additionally checks the delegation it has just received
  against the transaction it took part in. See verify_delegation_receipt.

    python -m pip install 'cryptography>=43'
    python examples/verify.py

Exits 0 when every check passes and non-zero otherwise. Checks raise
VerificationError rather than using `assert`, so `python -O` does not disable
them.
"""
import base64
import hashlib
import json
import math
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

HERE = Path(__file__).resolve().parent
EXAMPLE = HERE / '01'

# The examples are generated with anchored timestamps, so temporal claims are
# evaluated against that epoch rather than the wall clock.
EVALUATION_TIME = 1793602800

KB_SD_JWT_KB = 'kb-sd-jwt+kb'
KB_SD_JWT = 'kb+sd-jwt'
SD_JWT = 'sd+jwt'

# Claims the draft gives delegation-specific meaning to in Security Claim
# Semantics. When present they MUST sit directly in the base KB-SD-JWT payload
# and MUST NOT be selectively disclosable. Claims of the same name inside a
# Delegate Payload are application content and are not covered by this rule.
SECURITY_CLAIMS = frozenset(
    {'cnf', 'iat', 'exp', 'nbf', 'aud', 'nonce', 'sd_hash', 'issuer_jwt_hash'})

# How far a delegation's iat may sit from the delegation transaction the
# Delegate Holder is party to. Only a Delegate Holder applies this; a Verifier
# never applies a creation-time window to a past delegation step.
DELEGATION_IAT_LEEWAY = 300


class VerificationError(Exception):
    """Raised when any check on a presented dSD-JWT fails."""


def require(condition, message):
    if not condition:
        raise VerificationError(message)
    return condition


# --- JOSE primitives -------------------------------------------------------

def b64u_decode(segment):
    require(isinstance(segment, str) and segment != '', 'empty base64url segment')
    require('=' not in segment, 'base64url segment is padded')
    return base64.urlsafe_b64decode(segment + '=' * ((-len(segment)) % 4))


def json_decode_segment(segment, what):
    try:
        value = json.loads(b64u_decode(segment))
    except (ValueError, base64.binascii.Error) as exc:
        raise VerificationError(f'{what} is not base64url-encoded JSON: {exc}') from exc
    require(isinstance(value, dict), f'{what} is not a JSON object')
    return value


def sha256_b64u(data):
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')


def public_key_from_jwk(jwk, what):
    require(isinstance(jwk, dict), f'{what} is not a JWK object')
    require(jwk.get('kty') == 'EC', f'{what} has unsupported kty {jwk.get("kty")!r}')
    require(jwk.get('crv') == 'P-256', f'{what} has unsupported crv {jwk.get("crv")!r}')
    for member in ('x', 'y'):
        require(member in jwk, f'{what} is missing {member}')
    require('d' not in jwk, f'{what} contains private key material')
    numbers = ec.EllipticCurvePublicNumbers(
        int.from_bytes(b64u_decode(jwk['x']), 'big'),
        int.from_bytes(b64u_decode(jwk['y']), 'big'),
        ec.SECP256R1(),
    )
    return numbers.public_key()


def verify_compact_jws(token, public_key, what):
    """Verify a compact JWS and return (header, payload)."""
    parts = token.split('.')
    require(len(parts) == 3, f'{what} is not a three-segment compact JWS')
    encoded_header, encoded_payload, encoded_signature = parts

    header = json_decode_segment(encoded_header, f'{what} protected header')
    payload = json_decode_segment(encoded_payload, f'{what} payload')

    require(header.get('alg') == 'ES256', f'{what} alg is {header.get("alg")!r}, expected ES256')

    signature = b64u_decode(encoded_signature)
    require(len(signature) == 64, f'{what} signature is not 64 bytes')
    r = int.from_bytes(signature[:32], 'big')
    s = int.from_bytes(signature[32:], 'big')
    signing_input = f'{encoded_header}.{encoded_payload}'.encode('ascii')
    try:
        public_key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise VerificationError(f'{what} signature does not verify') from exc

    return header, payload


# --- RFC 9901 disclosures --------------------------------------------------

def decode_disclosure(encoded, what):
    try:
        contents = json.loads(b64u_decode(encoded))
    except (ValueError, base64.binascii.Error) as exc:
        raise VerificationError(f'{what} is not a base64url-encoded JSON array: {exc}') from exc
    require(isinstance(contents, list), f'{what} is not a JSON array')
    require(len(contents) in (2, 3), f'{what} has {len(contents)} elements, expected 2 or 3')
    return contents, sha256_b64u(encoded.encode('ascii'))


def array_element_digest(element, what):
    """Return the digest of an RFC 9901 selectively disclosable array element."""
    require(isinstance(element, dict), f'{what} is not an object; a bare digest string is invalid')
    require(list(element) == ['...'], f'{what} must have exactly one member named "..."')
    require(isinstance(element['...'], str), f'{what} digest is not a string')
    return element['...']


# --- dSD-JWT serialization -------------------------------------------------

def read_token(path):
    """Read a committed example, removing only the presentational line breaks."""
    return path.read_text().replace('\n', '')


def parse_components(serialized, what):
    """Split a dSD-JWT or dSD-JWT+KB into its component groups.

    Returns (groups, kind) where each group is a list whose first element is a
    JWT and whose remaining elements are that component's disclosures, and kind
    is 'dSD-JWT' or 'dSD-JWT+KB'.
    """
    require('~' in serialized, f'{what} contains no tilde separator')
    require('~~~' not in serialized, f'{what} has a chain boundary with more than one empty component')

    parts = serialized.split('~')
    if parts[-1] == '':
        kind = 'dSD-JWT'
        parts = parts[:-1]
    else:
        kind = 'dSD-JWT+KB'

    groups, current = [], []
    for part in parts:
        if part == '':
            require(current, f'{what} has an empty component group')
            groups.append(current)
            current = []
        else:
            current.append(part)
    require(current, f'{what} ends with a chain boundary and no following component')
    groups.append(current)

    require(len(groups) >= 2, f'{what} has fewer than two components; not a delegated SD-JWT')
    for index, group in enumerate(groups):
        require(group[0].count('.') == 2, f'{what} component {index} does not start with a JWT')
    return groups, kind


def serialize_group(group):
    """Reproduce the bytes an sd_hash is computed over, per RFC 9901 Section 4.3.1."""
    return '~'.join(group) + '~'


# --- Chain verification ----------------------------------------------------

def verify_sd_jwt_disclosures(payload, disclosures, what):
    """Check that every presented disclosure is committed to in _sd."""
    declared = payload.get('_sd', [])
    require(isinstance(declared, list), f'{what} _sd is not an array')
    resolved = {}
    for encoded in disclosures:
        contents, dig = decode_disclosure(encoded, f'{what} disclosure')
        require(dig in declared,
                f'{what} presents a disclosure whose digest {dig} is not in _sd')
        require(len(contents) == 3, f'{what} object disclosure must have three elements')
        resolved[contents[1]] = contents[2]
    return resolved


def verify_delegate_payload(payload, group, what, allow_multiple=False):
    """Resolve the disclosed Delegate Payload(s) of a KB-SD-JWT.

    A Verifier requires exactly one disclosed element. A Delegate Holder
    checking the delegation it has just received MAY see more than one, so
    `allow_multiple` relaxes that single check and nothing else.
    """
    entries = payload.get('delegate_payload')
    require(isinstance(entries, list) and entries, f'{what} has no delegate_payload array')
    digests = [array_element_digest(entry, f'{what} delegate_payload entry') for entry in entries]

    disclosed = []
    for encoded in group[1:]:
        contents, dig = decode_disclosure(encoded, f'{what} disclosure')
        if dig in digests:
            require(len(contents) == 2,
                    f'{what} Delegate Payload disclosure must be an array disclosure')
            require(isinstance(contents[1], dict), f'{what} Delegate Payload is not an object')
            disclosed.append((contents[1], encoded, dig))

    if allow_multiple:
        require(disclosed, f'{what} discloses no delegate_payload element')
    else:
        require(len(disclosed) == 1,
                f'{what} discloses {len(disclosed)} delegate_payload elements, expected exactly one')

    consumed = {encoded for _, encoded, _ in disclosed}
    remaining = [d for d in group[1:] if d not in consumed]
    return [item[0] for item in disclosed], remaining


def resolve_kb_disclosures(kb_payload, delegate_payloads, disclosures, what):
    """Resolve a KB-SD-JWT's remaining disclosures.

    Each one must be committed to either by the KB-SD-JWT's own top-level `_sd`
    or by the `_sd` of a disclosed Delegate Payload. A top-level disclosure that
    introduces a security claim is rejected: the draft requires those claims to
    sit directly in the base payload. A top-level disclosure of any other claim
    is legitimate and is returned to the caller.
    """
    top_declared = kb_payload.get('_sd', [])
    require(isinstance(top_declared, list), f'{what} _sd is not an array')
    payload_declared = []
    for delegate_payload in delegate_payloads:
        declared = delegate_payload.get('_sd', [])
        require(isinstance(declared, list), f'{what} Delegate Payload _sd is not an array')
        payload_declared.extend(declared)

    top_level, application = {}, {}
    for encoded in disclosures:
        contents, dig = decode_disclosure(encoded, f'{what} disclosure')
        require(len(contents) == 3, f'{what} object disclosure must have three elements')
        name, value = contents[1], contents[2]
        if dig in top_declared:
            require(name not in SECURITY_CLAIMS,
                    f'{what} introduces the security claim {name!r} through a Disclosure at the '
                    'top level of the KB-SD-JWT payload; it must be in the base payload')
            top_level[name] = value
        elif dig in payload_declared:
            application[name] = value
        else:
            raise VerificationError(
                f'{what} presents a disclosure whose digest {dig} is in no _sd array')
    return top_level, application


# --- Validity period -------------------------------------------------------
# The draft's Validity Period section. Each component carries its own window,
# the chain is valid only while every component is, and a delegation may only
# narrow the window it inherits.

def numeric_date(payload, name, what):
    """Return a NumericDate claim, or None when the claim is absent.

    [@!RFC7519] defines a NumericDate as a JSON number of seconds since the
    epoch, so a non-integer value is allowed. Absence and `null` are
    different: a claim that is present but is not a number is malformed, and
    is reported as such rather than being read as a claim that was left out.
    """
    if name not in payload:
        return None
    value = payload[name]
    require(isinstance(value, (int, float)) and not isinstance(value, bool),
            f'{what} {name} is {value!r}, which is not a NumericDate')
    require(not isinstance(value, float) or math.isfinite(value),
            f'{what} {name} is {value!r}, which is not a finite NumericDate')
    return value


def check_temporal_claim_types(payload, what, require_iat):
    """Check that iat, exp and nbf are well formed, without judging their values.

    Validating the type of `iat` is not the same as checking its freshness:
    the draft forbids a Verifier from applying a creation-time window to a
    past delegation step, but a malformed `iat` is still malformed.
    """
    if require_iat:
        require('iat' in payload, f'{what} has no iat')
    numeric_date(payload, 'iat', what)
    numeric_date(payload, 'exp', what)
    numeric_date(payload, 'nbf', what)


def check_validity_period(payload, what, bounds, require_exp, now=EVALUATION_TIME):
    """Check one component's window and return the bounds it passes on.

    `bounds` is (exp, nbf): the tightest expiry and the latest not-before seen
    so far, either of which may be None when no preceding component set one.
    """
    previous_exp, previous_nbf = bounds

    if require_exp:
        require('exp' in payload, f'{what} has no exp; exp is REQUIRED in every KB-SD-JWT')

    exp = numeric_date(payload, 'exp', what)
    if exp is not None:
        # Strictly before: a component whose exp equals the evaluation time has
        # expired.
        require(now < exp, f'{what} has expired: exp {exp} is not after the evaluation time {now}')
        if previous_exp is not None:
            require(exp <= previous_exp,
                    f'{what} exp {exp} is later than a preceding exp {previous_exp}; '
                    'a delegation must not widen the validity period')

    nbf = numeric_date(payload, 'nbf', what)
    if nbf is not None:
        if previous_nbf is not None:
            require(nbf >= previous_nbf,
                    f'{what} nbf {nbf} is earlier than a preceding nbf {previous_nbf}; '
                    'a delegation must not widen the validity period')

    # A component without nbf stays bound by every preceding nbf, so the
    # effective lower bound is the latest one seen so far.
    effective_nbf = nbf if nbf is not None else previous_nbf
    if effective_nbf is not None:
        source = 'its nbf' if nbf is not None else 'a preceding nbf'
        require(now >= effective_nbf,
                f'{what} is not yet valid: the evaluation time {now} is before '
                f'{source} {effective_nbf}')

    tightest_exp = exp if previous_exp is None else (
        previous_exp if exp is None else min(exp, previous_exp))
    latest_nbf = effective_nbf
    return tightest_exp, latest_nbf


def verify_chain(serialized, trust_anchors, what, allow_multiple_delegate_payload=False):
    """Verify a presented dSD-JWT end to end and return a per-layer report.

    Only the draft's requirements are checked here. Expectations that belong to
    this example rather than to the specification — which audience each step
    names, which mandates each Verifier should see — live in the sample
    functions below, so that the two are not confused with one another.

    `allow_multiple_delegate_payload` relaxes the single-element rule on the
    final KB-SD-JWT for a Delegate Holder checking a delegation it has just
    received; see verify_delegation_receipt.
    """
    groups, kind = parse_components(serialized, what)

    # These examples are dSD-JWTs. A dSD-JWT+KB ends with a KB-JWT that this
    # verifier does not process, so it is refused rather than silently treated
    # as a disclosure of the final component.
    require(kind == 'dSD-JWT',
            f'{what} is a dSD-JWT+KB; this example verifier does not process the final KB-JWT '
            'and will not report an unchecked presentation as verified')

    issuer_jwk = trust_anchors.get('issuer-key-1')
    require(issuer_jwk is not None, 'trust anchors do not contain the Issuer key')

    # --- Layer 1: the Issuer-signed SD-JWT, verified against the trust anchor.
    sd_jwt_group = groups[0]
    header, payload = verify_compact_jws(
        sd_jwt_group[0], public_key_from_jwk(issuer_jwk, 'Issuer trust anchor'), f'{what} SD-JWT')
    require(header.get('typ') == SD_JWT,
            f'{what} SD-JWT typ is {header.get("typ")!r}, expected {SD_JWT!r}')
    disclosed = verify_sd_jwt_disclosures(payload, sd_jwt_group[1:], f'{what} SD-JWT')

    # [@!RFC9901, section 9.7] says exp and nbf should not be made selectively
    # disclosable. If an Issuer did so anyway and the Holder disclosed the
    # claim, the bound it carries is real: the result of processing the
    # Disclosure is applied, not dropped because it did not arrive in the
    # signed payload.
    effective = dict(payload)
    for name in ('exp', 'nbf'):
        if name in disclosed:
            require(name not in payload,
                    f'{what} SD-JWT carries {name} both in the payload and in a Disclosure')
            effective[name] = disclosed[name]

    check_temporal_claim_types(effective, f'{what} SD-JWT', require_iat=False)
    # exp is not required of the initial SD-JWT; only KB-SD-JWTs must carry it.
    bounds = check_validity_period(effective, f'{what} SD-JWT', (None, None), require_exp=False)

    report = [{'layer': 'SD-JWT', 'typ': header.get('typ'), 'payload': payload,
               'disclosed_claims': disclosed, 'effective_payload': effective}]

    previous_payload = payload
    previous_group = sd_jwt_group

    kb_groups = groups[1:]
    for index, group in enumerate(kb_groups):
        label = f'{what} KB-SD-JWT[{index}]'
        is_final = index == len(kb_groups) - 1

        # The signing key comes from the preceding component's cnf, never from a
        # fixture: this is what makes the delegation chain load-bearing.
        cnf = previous_payload.get('cnf')
        require(isinstance(cnf, dict) and 'jwk' in cnf,
                f'{label} predecessor has no cnf.jwk to verify this component against')
        signer = public_key_from_jwk(cnf['jwk'], f'{label} predecessor cnf.jwk')

        header, payload = verify_compact_jws(group[0], signer, label)
        typ = header.get('typ')
        if is_final and kind == 'dSD-JWT':
            require(typ in (KB_SD_JWT, KB_SD_JWT_KB),
                    f'{label} typ is {typ!r}, expected {KB_SD_JWT!r} or {KB_SD_JWT_KB!r}')
        else:
            require(typ == KB_SD_JWT_KB, f'{label} typ is {typ!r}, expected {KB_SD_JWT_KB!r}')

        # Per PR #15 a KB-SD-JWT+KB carries cnf in its base payload.
        if typ == KB_SD_JWT_KB:
            require(isinstance(payload.get('cnf'), dict) and 'jwk' in payload['cnf'],
                    f'{label} is a KB-SD-JWT+KB but its base payload has no cnf.jwk')

        # Binding to the preceding component, recomputed from the wire bytes.
        if 'sd_hash' in payload:
            expected = sha256_b64u(serialize_group(previous_group).encode('ascii'))
            require(payload['sd_hash'] == expected,
                    f'{label} sd_hash does not match the preceding component and its disclosures')
            binding = 'sd_hash'
        else:
            require('issuer_jwt_hash' in payload,
                    f'{label} has neither sd_hash nor issuer_jwt_hash')
            expected = sha256_b64u(previous_group[0].encode('ascii'))
            require(payload['issuer_jwt_hash'] == expected,
                    f'{label} issuer_jwt_hash does not match the preceding JWT')
            binding = 'issuer_jwt_hash'

        # iat records when this delegation step was created. The draft forbids
        # a Verifier from applying the RFC 9901 KB-JWT creation-time window to
        # it, so its presence and type are checked but its value is not judged.
        check_temporal_claim_types(payload, label, require_iat=True)

        bounds = check_validity_period(payload, label, bounds, require_exp=True)

        # aud and nonce belong to the delegation step that created this
        # component. A Verifier must not require them to name itself; it only
        # requires that the step recorded them.
        require(isinstance(payload.get('aud'), str) and payload['aud'],
                f'{label} has no aud identifying the recipient of this delegation step')
        require(isinstance(payload.get('nonce'), str) and payload['nonce'],
                f'{label} has no nonce for this delegation step')

        delegate_payloads, claim_disclosures = verify_delegate_payload(
            payload, group, label,
            allow_multiple=allow_multiple_delegate_payload and is_final)
        top_level_claims, claims = resolve_kb_disclosures(
            payload, delegate_payloads, claim_disclosures, label)

        report.append({
            'layer': f'KB-SD-JWT[{index}]',
            'typ': typ,
            'binding': binding,
            'payload': payload,
            'delegate_payload': delegate_payloads[0],
            'delegate_payloads': delegate_payloads,
            'disclosed_claims': claims,
            'disclosed_top_level_claims': top_level_claims,
        })

        previous_payload = payload
        previous_group = group

    return {'kind': kind, 'layers': report}


def verify_delegation_receipt(serialized, trust_anchors, what, *,
                              expected_aud, expected_nonce, expected_cnf_jwk=None,
                              transaction_time=EVALUATION_TIME,
                              iat_leeway=DELEGATION_IAT_LEEWAY):
    """Verify a delegation as its receiving Delegate Holder, not as a Verifier.

    The chain is checked exactly as a Verifier would check it, and then the
    newly created KB-SD-JWT — the last one — is checked against the delegation
    transaction this Delegate Holder is party to: it must name this Delegate
    Holder in `aud`, answer the challenge it issued in `nonce`, have been
    created around the time of that transaction, and, when it is a
    KB-SD-JWT+KB, name this Delegate Holder's own key in `cnf`.

    The delegated credential must be a dSD-JWT; a dSD-JWT+KB is refused because
    its final KB-JWT is not verified by these steps.
    """
    _, kind = parse_components(serialized, what)
    require(kind == 'dSD-JWT',
            f'{what} is a {kind}; a Delegate Holder must reject a dSD-JWT+KB, as its final '
            'KB-JWT is not verified by these steps')

    result = verify_chain(serialized, trust_anchors, what,
                          allow_multiple_delegate_payload=True)
    payload = result['layers'][-1]['payload']
    label = f'{what} newly created KB-SD-JWT'

    require(payload.get('aud') == expected_aud,
            f'{label} aud is {payload.get("aud")!r}, but this Delegate Holder is '
            f'{expected_aud!r}')
    require(payload.get('nonce') == expected_nonce,
            f'{label} nonce is {payload.get("nonce")!r}, which is not the challenge this '
            'Delegate Holder issued for the delegation transaction')
    require(abs(payload['iat'] - transaction_time) <= iat_leeway,
            f'{label} iat {payload["iat"]} is not consistent with the delegation transaction '
            f'at {transaction_time}')

    if result['layers'][-1]['typ'] == KB_SD_JWT_KB:
        require(expected_cnf_jwk is not None,
                f'{label} is a KB-SD-JWT+KB, so the Delegate Holder must know its own key to '
                'check cnf against')
        presented = payload.get('cnf', {}).get('jwk')
        require(presented == expected_cnf_jwk,
                f'{label} cnf does not name this Delegate Holder\'s public key')

    return result


# --- Sample-specific checks -------------------------------------------------
# Not normative requirements of Delegate SD-JWT. These exercise this example's
# own expectations: which audience each delegation step names, and the
# application content, which the specification does not define.

def verify_sample_audiences(result, expected, what):
    """Check the aud of each delegation step against this example's script.

    A Verifier must not do this: `aud` on a KB-SD-JWT names the recipient of
    that delegation step, not the Verifier. It is checked here only because
    this example knows which parties its own chain was built for.
    """
    steps = [layer for layer in result['layers'] if layer['layer'] != 'SD-JWT']
    require(len(steps) == len(expected),
            f'{what} has {len(steps)} delegation steps, the example expects {len(expected)}')
    for index, (layer, want) in enumerate(zip(steps, expected)):
        got = layer['payload'].get('aud')
        require(got == want,
                f'{what} KB-SD-JWT[{index}] aud is {got!r}, the example expects {want!r}')

def verify_application_constraints(delegation, payment, checkout, trust_anchors):
    delegated = delegation['layers'][-1]['disclosed_claims']
    require(set(delegated) == {'payment_mandate', 'checkout_mandate'},
            'the delegation should disclose both application mandates')

    pay_terminal = payment['layers'][-1]
    check_terminal = checkout['layers'][-1]

    pay_mandate = pay_terminal['delegate_payload']
    check_mandate = check_terminal['delegate_payload']

    require(pay_mandate.get('transaction_id') == check_mandate.get('checkout_hash'),
            'the two presentations do not reference the same transaction digest')

    merchant_jwk = trust_anchors.get('merchant-key-1')
    require(merchant_jwk is not None, 'trust anchors do not contain the merchant key')
    _, checkout_claims = verify_compact_jws(
        check_mandate['checkout_jwt'],
        public_key_from_jwk(merchant_jwk, 'merchant trust anchor'),
        'application checkout JWT')
    require(check_mandate['checkout_hash'] ==
            sha256_b64u(check_mandate['checkout_jwt'].encode('ascii')),
            'checkout_hash is not the digest of the presented checkout JWT')

    allowed = delegated['payment_mandate']['payment_amount']['max_amount']
    require(pay_mandate['payment_amount']['amount'] <= allowed,
            'the presented payment amount exceeds the delegated maximum')
    require(pay_mandate['payment_amount']['currency'] == checkout_claims['currency'],
            'the presented currency does not match the checkout')

    permitted = {item['sku'] for item in delegated['checkout_mandate']['allowed_items']}
    for line in check_mandate['line_items']:
        require(line['sku'] in permitted,
                f'line item {line["sku"]!r} is not among the delegated allowed_items')


def verify_selective_disclosure(payment, checkout):
    """Neither Verifier may receive the claim disclosed to the other."""
    pay_claims = set(payment['layers'][1]['disclosed_claims'])
    check_claims = set(checkout['layers'][1]['disclosed_claims'])
    require(pay_claims == {'payment_mandate'},
            f'the payment presentation discloses {sorted(pay_claims)}, expected only payment_mandate')
    require(check_claims == {'checkout_mandate'},
            f'the checkout presentation discloses {sorted(check_claims)}, expected only checkout_mandate')


# --- Entry point -----------------------------------------------------------

def load_trust_anchors(directory=EXAMPLE):
    return json.loads((directory / 'trust_anchors.json').read_text())


def verify_examples(directory=EXAMPLE):
    trust_anchors = load_trust_anchors(directory)

    issuance = read_token(directory / 'sd_jwt_issuance.txt')
    require(issuance.endswith('~'), 'the issued SD-JWT does not end with a tilde')
    require('~~' not in issuance, 'the issued SD-JWT should have no delegation boundary')

    # The Delegate Holder's view of the delegation it receives: the chain, plus
    # the checks only it can make against the delegation transaction.
    delegation = verify_delegation_receipt(
        read_token(directory / 'dsd_jwt_delegation.txt'), trust_anchors, 'delegation',
        expected_aud='https://agent.example.test',
        expected_nonce='holder-nonce-demo',
        expected_cnf_jwk=trust_anchors.get('agent-key-1'))

    # A Verifier's view of the two presentations.
    payment = verify_chain(
        read_token(directory / 'presentation_payment.txt'), trust_anchors,
        'payment presentation')
    checkout = verify_chain(
        read_token(directory / 'presentation_checkout.txt'), trust_anchors,
        'checkout presentation')

    verify_sample_audiences(delegation, ['https://agent.example.test'], 'delegation')
    verify_sample_audiences(
        payment, ['https://agent.example.test', 'https://network.example.test'],
        'payment presentation')
    verify_sample_audiences(
        checkout, ['https://agent.example.test', 'https://merchant.example.test'],
        'checkout presentation')

    for name, result in (('delegation', delegation), ('payment presentation', payment),
                         ('checkout presentation', checkout)):
        require(result['kind'] == 'dSD-JWT', f'{name} is a {result["kind"]}, expected a dSD-JWT')

    require(len(delegation['layers']) == 2, 'the delegation should have two components')
    require(len(payment['layers']) == 3, 'the payment presentation should have three components')
    require(len(checkout['layers']) == 3, 'the checkout presentation should have three components')

    # Each presentation's terminal sd_hash covers the serialization of the
    # preceding KB-SD-JWT+KB prepared for that Verifier. Replacing that
    # component with the serialization prepared for the other Verifier
    # therefore causes sd_hash verification to fail.
    pay_hash = payment['layers'][2]['payload']['sd_hash']
    check_hash = checkout['layers'][2]['payload']['sd_hash']
    require(pay_hash != check_hash,
            'the two terminal sd_hash values are identical; '
            'they must cover Verifier-specific serializations')

    verify_selective_disclosure(payment, checkout)
    verify_application_constraints(delegation, payment, checkout, trust_anchors)

    return delegation, payment, checkout


def main():
    try:
        verify_examples()
    except VerificationError as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        return 1
    print('PASS: signatures, typ values, disclosures, Array Disclosure form, '
          'recomputed sd_hash bindings, cnf delegation chain, validity periods and their '
          'narrowing, security claims kept out of Disclosures, chain structure, '
          'the Delegate Holder\'s checks on the delegation it receives, '
          'selective disclosure separation and application constraints')
    return 0


if __name__ == '__main__':
    sys.exit(main())
