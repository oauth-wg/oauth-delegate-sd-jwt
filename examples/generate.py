#!/usr/bin/env python3
"""Generate and self-verify the worked dSD-JWT example used in the draft.

Deterministic: fixed demonstration keys and a fixed epoch, so re-running
reproduces the committed files byte for byte.

    python -m pip install 'cryptography>=43'
    python examples/generate.py

Demonstration keys are derived from small integers and MUST NOT be used
anywhere outside this example.

The self-check below raises GenerationError rather than using `assert`, so
`python -O` does not disable it.
"""
import base64, hashlib, json, math
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

OUT = Path(__file__).resolve().parent / '01'
NOW = 1793602800  # fixed demonstration epoch


class GenerationError(Exception):
    """Raised when the generator's own self-check fails."""


def require(condition, message):
    # Not `assert`: the self-check must still run under `python -O`.
    if not condition:
        raise GenerationError(message)
    return condition

def js(v): return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()
def b64(data): return base64.urlsafe_b64encode(data).decode().rstrip('=')
def un64(x): return base64.urlsafe_b64decode(x+'='*((-len(x))%4))
def digest(data): return b64(hashlib.sha256(data).digest())
def sd_hash(serialized): return digest(serialized.encode('ascii'))
def key(i): return ec.derive_private_key(i, ec.SECP256R1())  # DEMO ONLY, NEVER reuse
ISSUER, HOLDER, AGENT, MERCHANT = [key(i) for i in (1001, 1002, 1003, 1004)]

def jwk(k):
    pub = k.public_key().public_numbers()
    return {'kty':'EC','crv':'P-256','x':b64(pub.x.to_bytes(32,'big')),'y':b64(pub.y.to_bytes(32,'big'))}
def verify_key(k): return k.public_key()
def sign(header, payload, private):
    # RFC 6979 deterministic ECDSA, so re-running reproduces the committed bytes.
    hp=b64(js(header))+'.'+b64(js(payload))
    der=private.sign(hp.encode(),ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r,s=decode_dss_signature(der)
    return hp+'.'+b64(r.to_bytes(32,'big')+s.to_bytes(32,'big'))
def decode(jwt):
    h,p,s=jwt.split('.')
    return json.loads(un64(h)),json.loads(un64(p)),(h+'.'+p).encode(),un64(s)
def check(jwt, public, typ, require_exp=True, bound_exp=None, bound_nbf=None):
    h,p,data,signature=decode(jwt)
    require(h['typ']==typ, f'typ is {h["typ"]!r}, expected {typ!r}')
    require(h['alg']=='ES256', f'alg is {h["alg"]!r}, expected ES256')
    require(len(signature)==64, 'signature is not 64 bytes')
    r=int.from_bytes(signature[:32],'big');s=int.from_bytes(signature[32:],'big')
    public.verify(encode_dss_signature(r,s),data,ec.ECDSA(hashes.SHA256()))
    check_validity(p, typ, require_exp, bound_exp, bound_nbf)
    return p

def numeric_date(payload, name, what):
    # RFC 7519 NumericDate: a JSON number of seconds since the epoch. Absence
    # and null are different; a present claim that is not a number is an error.
    if name not in payload:
        return None
    value=payload[name]
    require(isinstance(value,(int,float)) and not isinstance(value,bool),
            f'{what} {name} is {value!r}, which is not a NumericDate')
    require(not isinstance(value,float) or math.isfinite(value),
            f'{what} {name} is {value!r}, which is not a finite NumericDate')
    return value

def check_validity(payload, what, require_exp=True, bound_exp=None, bound_nbf=None):
    # The draft's Validity Period rules, applied to what this generator emits.
    # iat records when the delegation was created, not the start of its
    # validity, so its type is checked but it is not used as a lower bound.
    numeric_date(payload,'iat',what)
    if require_exp:
        require('exp' in payload, f'{what} has no exp; exp is REQUIRED in every KB-SD-JWT')
    exp=numeric_date(payload,'exp',what)
    if exp is not None:
        require(NOW < exp, f'{what} exp {exp} is not after the demonstration epoch {NOW}')
        if bound_exp is not None:
            require(exp <= bound_exp, f'{what} exp {exp} widens a preceding exp {bound_exp}')
    nbf=numeric_date(payload,'nbf',what)
    if nbf is not None and bound_nbf is not None:
        require(nbf >= bound_nbf, f'{what} nbf {nbf} widens a preceding nbf {bound_nbf}')
    effective_nbf = nbf if nbf is not None else bound_nbf
    if effective_nbf is not None:
        require(NOW >= effective_nbf, f'{what} is not yet valid at the demonstration epoch')
    tightest = exp if bound_exp is None else (bound_exp if exp is None else min(exp, bound_exp))
    return tightest, effective_nbf

def disclosure(salt, name, value):
    enc=b64(js([salt,name,value]))
    return enc, digest(enc.encode('ascii'))

def array_disclosure(salt, value):
    enc=b64(js([salt,value]))
    return enc, digest(enc.encode('ascii'))

def array_digest(dig):
    # RFC 9901 represents a selectively disclosable array element as {"...": digest}.
    return {'...': dig}

# L1: Issuer-signed SD-JWT, cnf identifies the Holder, email selectively disclosable.
email_d,email_hash=disclosure('demo-email-salt','email','alice@example.test')
l1_payload={'iss':'https://issuer.example.test','sub':'user-42','iat':NOW,'exp':NOW+31536000,
            'vct':'https://example.test/credentials/card','cnf':{'jwk':jwk(HOLDER)},
            'pan_last_four':'4242','scheme':'example','_sd_alg':'sha-256','_sd':[email_hash]}
l1=sign({'alg':'ES256','typ':'sd+jwt','kid':'issuer-key-1'},l1_payload,ISSUER)
l1_present=l1+'~'+email_d+'~'

# L2: Holder delegates to the Delegate Holder. KB-SD-JWT+KB, so typ is "kb-sd-jwt+kb".
# The security claims, including cnf naming the Delegate Holder key, live in the base
# KB-SD-JWT payload; the Delegate Payload carries application content only.
# The vct values are illustrative only; they are not canonical structures of any
# payment protocol and are not intended to track one.
payment={'vct':'example.payment.mandate','payment_amount':{'currency':'JPY','max_amount':15000},
         'allowed_payees':['merchant.example.test']}
checkout={'vct':'example.checkout.mandate','allowed_merchants':['merchant.example.test'],
          'allowed_items':[{'sku':'SKU-BOOK-001','max_quantity':2}]}
pay_d,pay_hash=disclosure('demo-payment-salt','payment_mandate',payment)
checkout_d,checkout_hash=disclosure('demo-checkout-salt','checkout_mandate',checkout)
l2_delegate={'vct':'https://example.test/delegation','_sd':[pay_hash,checkout_hash]}
l2_dp,l2_dp_hash=array_disclosure('demo-l2-payload',l2_delegate)
l2_payload={'iat':NOW,'exp':NOW+86400,'nonce':'holder-nonce-demo','aud':'https://agent.example.test',
            'cnf':{'jwk':jwk(AGENT)},'sd_hash':sd_hash(l1_present),'_sd_alg':'sha-256',
            'delegate_payload':[array_digest(l2_dp_hash)]}
l2=sign({'alg':'ES256','typ':'kb-sd-jwt+kb','kid':'holder-key-1'},l2_payload,HOLDER)

# The Delegate Holder re-serializes L2 per Verifier, revealing only the relevant mandate.
l2_for_network=l2+'~'+l2_dp+'~'+pay_d+'~'
l2_for_merchant=l2+'~'+l2_dp+'~'+checkout_d+'~'
checkout_jwt=sign({'alg':'ES256','typ':'JWT','kid':'merchant-key-1'},
    {'iss':'https://merchant.example.test','iat':NOW,'exp':NOW+300,
     'items':[{'sku':'SKU-BOOK-001','quantity':1,'unit_price':12000}], 'currency':'JPY'},MERCHANT)
transaction_hash=digest(checkout_jwt.encode('ascii'))

l3_payment={'vct':'example.payment.mandate','payment_instrument':{'last_four':'4242'},
    'payment_amount':{'currency':'JPY','amount':12000},'payee':{'id':'merchant.example.test'},
    'transaction_id':transaction_hash}
l3_checkout={'vct':'example.checkout.mandate','checkout_jwt':checkout_jwt,
    'checkout_hash':transaction_hash,'line_items':[{'sku':'SKU-BOOK-001','quantity':1}]}

# L3: terminal KB-SD-JWT, so typ is "kb+sd-jwt".
def final(l2_presentation, audience, payload, salt):
    d, dh=array_disclosure(salt,payload)
    pl={'iat':NOW,'exp':NOW+300,'nonce':'agent-'+salt,'aud':audience,'sd_hash':sd_hash(l2_presentation),
        '_sd_alg':'sha-256','delegate_payload':[array_digest(dh)]}
    jwt=sign({'alg':'ES256','typ':'kb+sd-jwt','kid':'agent-key-1'},pl,AGENT)
    return jwt,d,pl
l3a,l3a_d,l3a_pl=final(l2_for_network,'https://network.example.test',l3_payment,'network')
l3b,l3b_d,l3b_pl=final(l2_for_merchant,'https://merchant.example.test',l3_checkout,'merchant')

# "~~" marks each SD-JWT / KB-SD-JWT boundary; the trailing "~" marks a dSD-JWT.
network=l1_present+'~'+l2_for_network+'~'+l3a+'~'+l3a_d+'~'
merchant=l1_present+'~'+l2_for_merchant+'~'+l3b+'~'+l3b_d+'~'
holder_to_agent=l1_present+'~'+l2+'~'+l2_dp+'~'+pay_d+'~'+checkout_d+'~'

def verify_disclosure(encoded, digest_expected):
    require(digest(encoded.encode('ascii'))==digest_expected,
            'disclosure digest does not match the value committed to in _sd')
    return json.loads(un64(encoded))

def array_element_digest(element):
    # Every delegate_payload entry must be an Array Disclosure digest object,
    # not a bare digest string.
    require(isinstance(element, dict) and list(element)==['...'],
            f'delegate_payload entry {element!r} is not an Array Disclosure digest object')
    require(isinstance(element['...'], str), 'delegate_payload digest is not a string')
    return element['...']

SECURITY_CLAIMS = ('cnf','iat','exp','nbf','aud','nonce','sd_hash','issuer_jwt_hash')

def check_base_payload_claims(payload, what):
    # The security claims must sit in the base payload, never behind a
    # Disclosure. This generator emits no top-level _sd on a KB-SD-JWT, so the
    # check is that it stays that way.
    require('_sd' not in payload,
            f'{what} has a top-level _sd; the security claims must not be disclosable')
    for name in SECURITY_CLAIMS:
        require(name not in payload.get('_sd', []), f'{what} discloses {name}')
    require('exp' in payload, f'{what} has no exp')
    require('iat' in payload, f'{what} has no iat')

def verify_all():
    # The initial SD-JWT need not carry exp, but this example's does.
    p1=check(l1,verify_key(ISSUER),'sd+jwt',require_exp=False)
    bound_exp,bound_nbf=check_validity(p1,'SD-JWT',require_exp=False)
    require(email_hash in p1['_sd'], 'the email digest is not committed to in _sd')
    verify_disclosure(email_d,email_hash)

    p2=check(l2,verify_key(HOLDER),'kb-sd-jwt+kb',bound_exp=bound_exp,bound_nbf=bound_nbf)
    check_base_payload_claims(p2,'L2 KB-SD-JWT')
    l2_exp,l2_nbf=check_validity(p2,'L2 KB-SD-JWT',bound_exp=bound_exp,bound_nbf=bound_nbf)
    require(p1['cnf']['jwk']==jwk(HOLDER), 'the SD-JWT cnf does not name the Holder key')
    # Per PR #15 cnf for a KB-SD-JWT+KB lives in the base payload, not the Delegate Payload.
    require(p2['cnf']['jwk']==jwk(AGENT), 'the L2 cnf does not name the Delegate Holder key')
    require(p2['sd_hash']==sd_hash(l1_present), 'the L2 sd_hash does not bind the SD-JWT')
    require(array_element_digest(p2['delegate_payload'][0])==l2_dp_hash,
            'the L2 delegate_payload digest does not match its disclosure')
    dp=verify_disclosure(l2_dp,l2_dp_hash)[1]
    require('cnf' not in dp, 'the Delegate Payload must not carry cnf')
    require(pay_hash in dp['_sd'] and checkout_hash in dp['_sd'],
            'the mandate digests are not committed to in the Delegate Payload _sd')
    require(verify_disclosure(pay_d,pay_hash)[1]=='payment_mandate', 'unexpected payment claim name')
    require(verify_disclosure(checkout_d,checkout_hash)[1]=='checkout_mandate',
            'unexpected checkout claim name')

    pa=check(l3a,verify_key(AGENT),'kb+sd-jwt',bound_exp=l2_exp,bound_nbf=l2_nbf)
    pb=check(l3b,verify_key(AGENT),'kb+sd-jwt',bound_exp=l2_exp,bound_nbf=l2_nbf)
    for label,p in (('L3 payment',pa),('L3 checkout',pb)):
        check_base_payload_claims(p,label)
    require(pa['aud']=='https://network.example.test', 'the payment presentation names the wrong aud')
    require(pb['aud']=='https://merchant.example.test', 'the checkout presentation names the wrong aud')
    require(pa['sd_hash']==sd_hash(l2_for_network), 'the payment sd_hash does not bind its L2')
    require(pb['sd_hash']==sd_hash(l2_for_merchant), 'the checkout sd_hash does not bind its L2')
    require(verify_disclosure(
        l3a_d,array_element_digest(pa['delegate_payload'][0]))[1]['transaction_id']==transaction_hash,
        'the payment mandate does not reference the checkout digest')
    require(verify_disclosure(
        l3b_d,array_element_digest(pb['delegate_payload'][0]))[1]['checkout_hash']==transaction_hash,
        'the checkout mandate does not reference the checkout digest')
    merchant_checkout=check(checkout_jwt,verify_key(MERCHANT),'JWT')
    require(merchant_checkout['currency']=='JPY', 'the checkout JWT currency changed')
    require(l3_payment['payment_amount']['amount']<=payment['payment_amount']['max_amount'],
            'the presented amount exceeds the delegated maximum')
    require(l3_checkout['line_items'][0]['sku'] in [x['sku'] for x in checkout['allowed_items']],
            'the presented sku is not among the delegated allowed_items')
    require(pay_d not in l2_for_merchant and checkout_d not in l2_for_network,
            'a mandate disclosure leaked into the other Verifier\'s serialization')
    # Every chain boundary uses exactly one empty component.
    for chain in (holder_to_agent, network, merchant):
        require('~~~' not in chain and chain.endswith('~'), 'malformed chain boundary')
    return True

verify_all()

OUT.mkdir(parents=True, exist_ok=True)
def wrap(s, n=68):
    return '\n'.join(s[i:i+n] for i in range(0, len(s), n))
def write(name, text): (OUT/name).write_text(text if text.endswith('\n') else text+'\n')
def write_json(name, obj): write(name, json.dumps(obj, indent=2, ensure_ascii=False))

def disclosures_md(items):
    out=[]
    for enc, dig in items:
        contents=json.loads(un64(enc))
        label=contents[1] if len(contents)==3 else 'Delegate Payload (array element)'
        out.append(f'__Disclosure for `{label}`:__\n\n```\nSHA-256 Hash: {dig}\n'
                   f'Disclosure:\n{wrap(enc)}\nContents:\n'
                   f'{json.dumps(contents, indent=2, ensure_ascii=False)}\n```\n')
    return '\n'.join(out)

# Keys a party to this example knows out of band: the Issuer (every Verifier),
# the merchant (the application-level check) and the Delegate Holder's own key,
# which only it uses, to check the cnf of the delegation it receives. Every
# other key in the chain is reached through a cnf claim.
write_json('trust_anchors.json', {
    'issuer-key-1': jwk(ISSUER),
    'merchant-key-1': jwk(MERCHANT),
    'agent-key-1': jwk(AGENT),
})

write_json('sd_jwt_header.json', decode(l1)[0])
write_json('sd_jwt_payload.json', l1_payload)
write('issuer_disclosures.md', disclosures_md([(email_d,email_hash)]))
write('sd_jwt_issuance.txt', wrap(l1_present))

write_json('kb_sd_jwt_header.json', decode(l2)[0])
write_json('kb_sd_jwt_payload.json', l2_payload)
write_json('delegate_payload.json', l2_delegate)
write('delegate_disclosures.md', disclosures_md(
    [(l2_dp,l2_dp_hash),(pay_d,pay_hash),(checkout_d,checkout_hash)]))
write('dsd_jwt_delegation.txt', wrap(holder_to_agent))

write_json('presentation_kb_header.json', decode(l3a)[0])
write_json('presentation_payment_kb_payload.json', l3a_pl)
write_json('presentation_payment_delegate_payload.json', l3_payment)
write('presentation_payment.txt', wrap(network))
write_json('presentation_checkout_delegate_payload.json', l3_checkout)
write('presentation_checkout.txt', wrap(merchant))

print('PASS: ES256 signatures, disclosures, chained sd_hash values, typ values, '
      'chain boundaries, checkout binding and constraint checks')
