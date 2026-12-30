# Examples

Worked example included by `draft-ietf-oauth-delegate-sd-jwt.md`, plus an
independent verifier for it.

```sh
python -m pip install 'cryptography>=43'

python examples/generate.py                                 # (re)generate 01/
python examples/verify.py                                   # verify 01/ independently
python -m unittest discover -s examples -p 'test_*.py'      # negative tests
```

All three run standalone. `verify.py` and the tests read only the committed
files, so neither needs `generate.py` to have run first.

## Generating

`generate.py` produces every artifact under `01/` and self-checks before
writing: ES256 signatures at each layer, disclosure digests, Array Disclosure
wrapping, chained `sd_hash` values, `typ` values at each chain position, chain
boundaries, and that each Verifier-specific presentation omits the other's
disclosure. It exits non-zero on any failure.

### Determinism

Signatures use RFC 6979 deterministic ECDSA, keys are derived from fixed
integers, and timestamps are anchored to a fixed epoch. Re-running therefore
reproduces the committed files byte for byte:

```sh
python examples/generate.py && git diff --exit-code examples/01
```

A non-empty diff means an input changed. This matters for an example whose
whole point is a chain of hashes: without determinism every regeneration
rewrites every `sd_hash` and the files cannot be reviewed as a diff.

## Verifying independently

`verify.py` exists because `generate.py` cannot check its own serialization. A
self-check that recomputes a digest using the same helper that produced it will
agree with itself even when both are wrong. `verify.py` shares nothing with the
generator:

* it imports no generator code and reads none of its variables;
* it reparses the tokens from the wire form in `01/*.txt`, removing only the
  presentational line breaks;
* it re-derives the `sd_hash` input by re-joining the parsed components, rather
  than reusing the strings the generator hashed;
* it never reconstructs a token from the generation algorithm;
* it uses no private key.

### Trust anchors and the `cnf` chain

`01/trust_anchors.json` holds the public keys a party to this example knows out
of band: the Issuer key, the merchant key used by the application-level check,
and the Delegate Holder's own key, which only the Delegate Holder uses, to check
the `cnf` of the delegation it receives. A Verifier needs the first two. Every
other key is reached through the chain itself.

The Issuer-signed JWT's `cnf` gives the key that must verify the first
KB-SD-JWT; that KB-SD-JWT's `cnf` gives the key that must verify the next
component, and so on. Replacing any `cnf` therefore breaks the following
signature, which is what makes the delegation relationship load-bearing rather
than decorative.

`cnf` for a KB-SD-JWT+KB lives in the **base KB-SD-JWT payload**, not in the
Delegate Payload, as
[Security Claim Semantics](../draft-ietf-oauth-delegate-sd-jwt.md) requires of
every security claim.

### What `verify.py` checks

| Area | Checks |
| :--- | :--- |
| JWS | three-segment structure, `alg` is `ES256`, unsecured and symmetric algorithms rejected, signature verified against the key from the preceding `cnf` |
| `typ` | `sd+jwt`, `kb-sd-jwt+kb` for every non-final component, `kb+sd-jwt` or `kb-sd-jwt+kb` for the final one |
| Disclosures | RFC 9901 decoding, digest recomputation, `_sd` membership, Array Disclosure `{"...": digest}` form, exactly one disclosed `delegate_payload` element |
| Binding | `sd_hash` or `issuer_jwt_hash` recomputed from the serialized predecessor; replacing a predecessor with the serialization prepared for the other Verifier makes `sd_hash` verification fail. This binds a component to its predecessor, not to an audience — `aud` does that |
| Delegation | `cnf` to next-signer correspondence, `aud` and `nonce` present per step |
| Validity period | `exp`, `nbf` and `iat` well formed as RFC 7519 NumericDates when present, with absence distinguished from `null`; `exp` REQUIRED in every KB-SD-JWT and optional on the initial SD-JWT; an `exp` or `nbf` recovered from a Disclosure on the initial SD-JWT applied as a bound; the evaluation time strictly before `exp` and at or after `nbf`; `exp` never later and `nbf` never earlier than any preceding component's; a component without `nbf` still bound by every preceding `nbf`; `iat` never treated as the start of validity |
| Security claims | `cnf`, `iat`, `exp`, `nbf`, `aud`, `nonce`, `sd_hash` and `issuer_jwt_hash` present directly in the base KB-SD-JWT payload; rejected when introduced by a Disclosure at the top level; claims of the same name inside a Delegate Payload unaffected |
| Structure | one empty component per boundary, no `~~~`, dSD-JWT distinguished from dSD-JWT+KB, final component placement |
| Selective disclosure | the payment presentation discloses only the payment claim, the checkout presentation only the checkout claim |
| Application | the two presentations reference the same transaction digest, the amount is within the delegated maximum, line items are within the delegated allow-list |

The application checks, and the expectation that each delegation step names a
particular audience, are kept in separate functions. They exercise this
example's own script and are **not** normative requirements of Delegate SD-JWT.

Checks raise `VerificationError` rather than using `assert`, so `python -O`
does not disable them.

### Verifier and Delegate Holder

The draft gives the two roles different checks, and `verify.py` separates them.

| | Verifier (`verify_chain`) | Delegate Holder (`verify_delegation_receipt`) |
| :--- | :--- | :--- |
| `aud` of a past step | present, but **not** required to name the Verifier | — |
| `nonce` of a past step | present, but **not** required to be the Verifier's challenge | — |
| `iat` of a past step | no creation-time window applied | — |
| `aud` of the new KB-SD-JWT | — | must name this Delegate Holder |
| `nonce` of the new KB-SD-JWT | — | must be the challenge it issued |
| `iat` of the new KB-SD-JWT | — | must fit the delegation transaction |
| `cnf` of the new KB-SD-JWT+KB | — | must be this Delegate Holder's own key |
| `delegate_payload` elements | exactly one disclosed | one **or more** disclosed |
| Format | dSD-JWT | dSD-JWT; a dSD-JWT+KB is refused |

Requiring a past step's `aud` or `nonce` to match the Verifier would break the
chain for everyone but the first Delegate Holder, which is why the draft
forbids it.

### What this verifier is not

`verify.py` verifies these examples. It is not a general RFC 9901
implementation. It supports ES256 and SHA-256 only, and it does not process a
dSD-JWT+KB's final KB-JWT — a dSD-JWT+KB is refused outright rather than
reported as verified with that component unchecked.

## Negative tests

`test_verify.py` works two ways.

**Mutating the committed tokens.** The bytes as committed, not any generator
variable, are edited and the verifier must reject them: tampered `sd_hash`,
tampered disclosure values, tampered signatures, wrong `typ`, unsecured `alg`,
mismatched `cnf`, a KB-SD-JWT+KB with no `cnf`, swapped per-Verifier
disclosures, a chain assembled from the other Verifier's component, bare
digests in `delegate_payload`, broken `~` boundaries and truncated chains.

Signature verification runs before the semantic checks, so editing a signed
claim is reported as a signature failure. These tests therefore assert that the
mutation is rejected at all, and the rules that tampering cannot reach
(Array Disclosure form, boundary grouping, digest recomputation, `typ` per
position) are covered by direct tests of those functions.

**Building correctly signed chains that break a rule.** A semantic rule cannot
be tested by editing a signed payload, because the signature fails first and
the rule is never reached. These cases therefore build their own chain with
test-only keys (`make_chain`), sign it properly, recompute every `sd_hash`, and
assert both that it is rejected *and* that the rejection is not a signature
failure. The keys live in the test file; `verify.py` still reads nothing from
the generator and holds no private key.

| Case | Expected |
| :--- | :--- |
| KB-SD-JWT without `exp` | Reject |
| `exp` later than a preceding `exp` | Reject |
| `exp` before the evaluation time | Reject |
| `exp` equal to the evaluation time | Reject |
| `nbf` after the evaluation time | Reject |
| `nbf` equal to the evaluation time | Accept |
| `nbf` earlier than a preceding `nbf` | Reject |
| preceding `nbf` in the future, `nbf` omitted | Reject |
| preceding `nbf` valid, `nbf` omitted | Accept |
| initial SD-JWT without `exp` | Accept |
| security claim disclosed at the KB-SD-JWT top level | Reject |
| application claim of the same name inside the Delegate Payload | Accept |
| ordinary (non-security) claim disclosed at the top level | Accept |
| Delegate Holder: `nonce` is not the challenge it issued | Reject |
| Delegate Holder: `aud` names someone else | Reject |
| Delegate Holder: `cnf` names another key | Reject |
| Delegate Holder: a dSD-JWT+KB is received | Reject |
| Verifier: a past step's `aud` differs from the Verifier | Accept |
| Verifier: a past step's `iat` is old but within the validity period | Accept |

Each Accept case satisfies every other requirement. The rules are also
exercised in isolation through direct tests of `check_validity_period`, which
is where the inherited-`nbf` bound is pinned down without the chain around it.

## Layout

| File | Contents |
| :--- | :--- |
| `generate.py` | Deterministic generator and self-check |
| `verify.py` | Independent verifier |
| `test_verify.py` | Negative tests |
| `01/trust_anchors.json` | Issuer, merchant and Delegate Holder public JWKs |
| `01/sd_jwt_header.json` | Issuer-signed JWT protected header (`typ: sd+jwt`) |
| `01/sd_jwt_payload.json` | Issuer-signed JWT payload |
| `01/issuer_disclosures.md` | Disclosure for the Issuer-signed JWT |
| `01/sd_jwt_issuance.txt` | SD-JWT as issued to the Holder |
| `01/kb_sd_jwt_header.json` | KB-SD-JWT+KB protected header (`typ: kb-sd-jwt+kb`) |
| `01/kb_sd_jwt_payload.json` | KB-SD-JWT+KB payload, including the security claims |
| `01/delegate_payload.json` | Delegate Payload carried by that KB-SD-JWT+KB |
| `01/delegate_disclosures.md` | Delegate Payload disclosure and its two claim disclosures |
| `01/dsd_jwt_delegation.txt` | dSD-JWT delegated to the Delegate Holder |
| `01/presentation_kb_header.json` | Terminal KB-SD-JWT protected header (`typ: kb+sd-jwt`) |
| `01/presentation_payment.txt` | dSD-JWT presented to the payment network |
| `01/presentation_payment_kb_payload.json` | Terminal KB-SD-JWT payload for that presentation |
| `01/presentation_payment_delegate_payload.json` | Its Delegate Payload |
| `01/presentation_checkout.txt` | dSD-JWT presented to the merchant |
| `01/presentation_checkout_delegate_payload.json` | Its Delegate Payload |

Both presentations reuse the same terminal protected header, so
`presentation_kb_header.json` covers each of them.

## Caveats

**Draft alignment.** These artifacts follow the draft as it now stands on
`main`: `cnf` and the other security claims sit in the base KB-SD-JWT payload
and are not selectively disclosable
([PR #15](https://github.com/oauth-wg/oauth-delegate-sd-jwt/pull/15)), and the
validity period rules and the separation of the Verifier's and Delegate
Holder's checks are those of
[PR #20](https://github.com/oauth-wg/oauth-delegate-sd-jwt/pull/20). Nothing
under `examples/` changes a normative requirement.

**Demonstration values.** Keys are derived from small integers and must not be
used outside this example. Timestamps are anchored rather than current, so the
example's `exp` and `nbf` values are evaluated against the anchored epoch
(`EVALUATION_TIME` in `verify.py`) and not against the wall clock.

**Application content.** Claim names and `vct` values below the
`delegate_payload` level are illustrative and are not defined by this
specification. The example is shaped like a payment delegation because that is
the motivating use case in the draft's Introduction, but the structures are
**not** canonical to AP2, Verifiable Intent, or any other payment protocol, and
are not intended to track one. The `vct` values use an `example.` prefix to
make that explicit.
