"""Gets a new certificate for the chat of SkLoL, with a new key, and writes both to a sealed file that SkLoL downloads.

    python renew.py chat.bin              the real one
    python renew.py chat.bin --staging    from the authority for tests, which SkLoL refuses

DUCKDNS_TOKEN has to be in the environment. It is never shown, and nothing is written unless all went well.
See docs/hiding.md of SkLoL.
"""

import datetime
import hashlib
import os
import sys
import time
import urllib.parse
import urllib.request

NAME = "sklol-chat"
HOST = f"{NAME}.duckdns.org"
AUTHORITY = "https://acme-v02.api.letsencrypt.org/directory"
STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"
# The same as in crates/core/src/certificate.rs. It keeps no secret: see there.
PHRASE = b"SkLoL chat certificate 1"
VISIBLE_TRIES, VISIBLE_IN_A_ROW, PAUSE = 60, 3, 3


def seal(data, start=None):
    """AES-256 in counter mode, after the first counter."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    start = start or os.urandom(16)
    cipher = Cipher(algorithms.AES(hashlib.sha256(PHRASE).digest()), modes.CTR(start)).encryptor()
    return start + cipher.update(data) + cipher.finalize()


def set_text(token, value, clear=False):
    """Writes the text of the domain. An error of urllib would show the address, and the token is in it."""
    query = {"domains": NAME, "token": token, "txt": value}
    if clear:
        query["clear"] = "true"
    address = "https://www.duckdns.org/update?" + urllib.parse.urlencode(query)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(address, timeout=20) as answer:
                if answer.read().decode().startswith("OK"):
                    return True
                print("DuckDNS refused the text")
        except Exception as error:
            print("DuckDNS did not answer:", type(error).__name__)
        time.sleep(5 * (attempt + 1))
    return False


def wait_for_text(value):
    """The name servers of DuckDNS do not all change at once."""
    import dns.resolver

    seen = 0
    for _ in range(VISIBLE_TRIES):
        try:
            answers = dns.resolver.resolve(f"_acme-challenge.{HOST}", "TXT", lifetime=5)
            found = [b"".join(answer.strings).decode() for answer in answers]
        except Exception:
            found = []
        seen = seen + 1 if value in found else 0
        if seen == VISIBLE_IN_A_ROW:
            return True
        time.sleep(PAUSE)
    return False


def issue(token, directory):
    """The certificate, those that vouch for it and the key, as text."""
    import josepy
    from acme import challenges, client, messages
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    account = josepy.JWKRSA(key=rsa.generate_private_key(65537, 2048))
    network = client.ClientNetwork(account, user_agent="acme-client")
    authority = client.ClientV2(client.ClientV2.get_directory(directory, network), network)
    authority.new_account(messages.NewRegistration.from_data(terms_of_service_agreed=True))

    key = ec.generate_private_key(ec.SECP256R1())
    names = x509.SubjectAlternativeName([x509.DNSName(f"*.{HOST}")])
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(names, critical=False)
        .sign(key, hashes.SHA256())
    )
    order = authority.new_order(request.public_bytes(serialization.Encoding.PEM))
    offered = order.authorizations[0].body.challenges
    challenge = next(each for each in offered if isinstance(each.chall, challenges.DNS01))
    answer, value = challenge.response_and_validation(account)
    if not set_text(token, value):
        raise SystemExit("the text was not written")
    try:
        if not wait_for_text(value):
            raise SystemExit("the text did not show up")
        authority.answer_challenge(challenge, answer)
        limit = datetime.datetime.now() + datetime.timedelta(minutes=3)
        chain = authority.poll_and_finalize(order, limit).fullchain_pem
    finally:
        set_text(token, "", clear=True)

    first = x509.load_pem_x509_certificates(chain.encode())[0]
    if first.public_key() != key.public_key():
        raise SystemExit("the certificate is not for the key")
    print("good until", first.not_valid_after_utc)
    text = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return chain.strip().encode() + b"\n" + text


def main(arguments):
    is_staging = "--staging" in arguments
    files = [each for each in arguments if each != "--staging"]
    token = os.environ.get("DUCKDNS_TOKEN", "").strip()
    if len(files) != 1 or not token:
        raise SystemExit(__doc__)
    sealed = seal(issue(token, STAGING if is_staging else AUTHORITY))
    with open(files[0] + ".new", "wb") as file:
        file.write(sealed)
    os.replace(files[0] + ".new", files[0])


if __name__ == "__main__":
    main(sys.argv[1:])
