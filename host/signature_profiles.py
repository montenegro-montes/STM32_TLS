"""Independent server-authentication profiles; never confuse signatures with KEX."""
from dataclasses import dataclass


@dataclass(frozen=True)
class SignatureProfile:
    id: int
    name: str
    key_algorithm: str
    sigalg: str
    curve: str = ''

    @property
    def tls_codepoint(self):
        if self.id < 3:
            return (0x0403,0x0503,0x0603)[self.id]
        return 0x0904+self.id-3 if self.id < 6 else 0x0911+self.id-6


PROFILES = [
    SignatureProfile(0, 'P-256/SHA-256', 'EC', 'ecdsa_secp256r1_sha256', 'prime256v1'),
    SignatureProfile(1, 'P-384/SHA-384', 'EC', 'ecdsa_secp384r1_sha384', 'secp384r1'),
    SignatureProfile(2, 'P-521/SHA-512', 'EC', 'ecdsa_secp521r1_sha512', 'secp521r1'),
    *[SignatureProfile(i+3, 'ML-DSA-'+level, 'ML-DSA-'+level, 'mldsa'+level)
      for i, level in enumerate(('44','65','87'))],
]
# Keep existing IDs/codepoints for the retained profiles; removed IDs stay unused.
for family_index, family in enumerate(('SHA2', 'SHAKE')):
    for variant_index, variant in enumerate(('128s', '192s', '256s')):
        identity = 6 + family_index * 6 + variant_index * 2
        PROFILES.append(SignatureProfile(identity, f'SLH-DSA-{family}-{variant}',
                       f'SLH-DSA-{family}-{variant}', f'slhdsa{family.lower()}{variant}'))

CAMPAIGN_PROFILES = tuple(PROFILES)


def profile(value):
    for item in PROFILES:
        if value == item.name or type(value) is int and value == item.id:
            return item
    raise ValueError('Unknown authentication signature profile: '+str(value))
