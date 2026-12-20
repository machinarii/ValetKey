"""Optional WebAuthn second factor. The approval worker owns all ceremony state."""
import hashlib
import json

from .approvals import Refused

try:
    from fido2 import features
    if hasattr(features, "webauthn_json_mapping"):  # Debian's python-fido2 1.2
        features.webauthn_json_mapping.enabled = True
    from fido2.server import Fido2Server
    from fido2.webauthn import (AttestedCredentialData, PublicKeyCredentialRpEntity,
                                PublicKeyCredentialUserEntity, UserVerificationRequirement)
except ImportError:
    Fido2Server = None


def server(host):
    if Fido2Server is None:
        raise Refused(503, "Install python3-fido2 on the broker to use passkeys.")
    return Fido2Server(PublicKeyCredentialRpEntity(id=host, name="ValetKey"),
                       verify_origin=lambda origin: origin == "https://" + host)


def begin(store, key, binding, host, credential=None):
    rp = server(host)
    uv = UserVerificationRequirement.REQUIRED
    if credential:
        options, state = rp.authenticate_begin([AttestedCredentialData(credential)], user_verification=uv)
    else:
        user = PublicKeyCredentialUserEntity(id=hashlib.sha256(binding).digest(), name=key[0], display_name=key[0])
        options, state = rp.register_begin(user, user_verification=uv)
    store.ceremonies[key, bool(credential)] = (binding, store.clock(), host, state)
    return dict(options)["publicKey"]


def finish(store, key, binding, host, payload, credential=None):
    pending = store.ceremonies.pop((key, bool(credential)), None)
    if not pending or pending[0] != binding or pending[2] != host or not 0 <= store.clock()-pending[1] < 120:
        raise Refused(403, "Passkey request expired. Start again.")
    rp = server(host)
    try:
        response = json.loads(payload)
        if credential:
            rp.authenticate_complete(pending[3], [AttestedCredentialData(credential)], response)
        else:
            data = rp.register_complete(pending[3], response).credential_data
            if not data or not data.credential_id or len(data) > 4096:
                raise ValueError()
            return bytes(data)
    except Exception:
        # Never propagate authenticator responses or library exception text into a page.
        raise Refused(403, "Could not verify the passkey. Start again.") from None
