# Reticulum License
#
# Copyright (c) 2016-2025 Mark Qvist
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# - The Software shall not be used in any kind of system which includes amongst
#   its functions the ability to purposefully do harm to human beings.
#
# - The Software shall not be used, directly or indirectly, in the creation of
#   an artificial intelligence, machine learning or language model training
#   dataset, including but not limited to any use that contributes to the
#   training or development of such a model or algorithm.
#
# - The above copyright notice and this permission notice shall be included in
#   all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import os
import time

from RNS.Cryptography import HMAC
from RNS.Cryptography import PKCS7
from RNS.Cryptography import AES
from RNS.Cryptography.AES import AES_128_CBC
from RNS.Cryptography.AES import AES_256_CBC

class Token():
    """
    This class provides a slightly modified implementation of the Fernet spec
    found at: https://github.com/fernet/spec/blob/master/Spec.md

    According to the spec, a Fernet token includes a one byte VERSION and
    eight byte TIMESTAMP field at the start of each token. These fields are
    not relevant to Reticulum. They are therefore stripped from this
    implementation, since they incur overhead and leak initiator metadata.
    """
    TOKEN_OVERHEAD  = 48 # Bytes

    @staticmethod
    def generate_key(mode=AES_256_CBC):
        if   mode == AES_128_CBC: return os.urandom(32)
        elif mode == AES_256_CBC: return os.urandom(64)
        else: raise TypeError(f"Invalid token mode: {mode}")

    def __init__(self, key=None, mode=AES):
        if key == None: raise ValueError("Token key cannot be None")

        if mode == AES:
            if len(key) == 32:
                self.mode = AES_128_CBC
                self._signing_key = key[:16]
                self._encryption_key = key[16:]

            elif len(key) == 64:
                self.mode = AES_256_CBC
                self._signing_key = key[:32]
                self._encryption_key = key[32:]

            else: raise ValueError("Token key must be 128 or 256 bits, not "+str(len(key)*8))

        else: raise TypeError(f"Invalid token mode: {mode}")


    def verify_hmac(self, token):
        if len(token) <= 32: raise ValueError("Cannot verify HMAC on token of only "+str(len(token))+" bytes")
        else:
            received_hmac = token[-32:]
            expected_hmac = HMAC.new(self._signing_key, token[:-32]).digest()

            if HMAC.compare_digest(received_hmac, expected_hmac): return True
            else: return False


    def encrypt(self, data = None):
        if not isinstance(data, bytes): raise TypeError("Token plaintext input must be bytes")
        iv = os.urandom(16)

        ciphertext = self.mode.encrypt(
            plaintext = PKCS7.pad(data),
            key = self._encryption_key,
            iv = iv)

        signed_parts = iv+ciphertext
        return signed_parts + HMAC.new(self._signing_key, signed_parts).digest()


    def decrypt(self, token = None):
        if not isinstance(token, bytes): raise TypeError("Token must be bytes")
        if not self.verify_hmac(token): raise ValueError("Token HMAC was invalid")

        iv = token[:16]
        ciphertext = token[16:-32]

        try:
            return PKCS7.unpad(
                self.mode.decrypt(
                    ciphertext = ciphertext,
                    key = self._encryption_key,
                    iv = iv))

        except Exception as e: raise ValueError(f"Could not decrypt token: {e}")

    def stream_decryptor(self, total_size):
        """
        Returns a ``TokenStreamDecryptor`` for incrementally decrypting a
        token of ``total_size`` bytes, or ``None`` if the active crypto
        provider does not support streaming decryption.
        """
        try:
            return TokenStreamDecryptor(self, total_size)
        except Exception:
            return None


class TokenStreamDecryptor():
    """
    Incremental counterpart to ``Token.decrypt()``. Accepts a token
    (iv + ciphertext + hmac) in arbitrary-sized chunks via ``update()``,
    which returns plaintext as it becomes available, and ``finalize()``,
    which verifies the HMAC, unpads the plaintext and returns the final
    plaintext tail.

    The total token size must be known up front, since the trailing 32
    bytes of the token are HMAC and not ciphertext. Authentication is
    deferred to ``finalize()``: callers must discard all emitted plaintext
    if ``finalize()`` raises.

    Only available when the pyca/cryptography provider is active; use
    ``Token.stream_decryptor()`` to obtain one, which returns ``None``
    when streaming is unsupported.
    """
    IV_SIZE     = 16
    HMAC_SIZE   = 32
    BLOCK_SIZE  = 16
    TAIL_HOLD   = 16  # Last plaintext block held back for PKCS7 unpadding

    def __init__(self, token, total_size):
        total_size = int(total_size)
        if total_size < self.IV_SIZE+self.HMAC_SIZE+self.BLOCK_SIZE:
            raise ValueError(f"Token of {total_size} bytes is too small for stream decryption")

        self.total_size   = total_size
        self._signing_key = token._signing_key
        self._encryption_key = token._encryption_key

        self._hmac     = HMAC.new(self._signing_key)
        self._iv       = b""
        self._decryptor = None
        self._carry    = b""  # Sub-block ciphertext remainder
        self._trailer  = b""  # Trailing HMAC bytes
        self._tail     = b""  # Held-back plaintext tail
        self._fed      = 0
        self._finalized = False

    def update(self, data):
        """
        Feeds the next chunk of the token and returns any plaintext that
        became available (possibly ``b""``).
        """
        if self._finalized: raise ValueError("Token stream already finalized")
        if not isinstance(data, bytes): raise TypeError("Token stream input must be bytes")

        start = self._fed
        end   = start+len(data)
        if end > self.total_size: raise ValueError("More data fed than the token size")

        ct_end = self.total_size - self.HMAC_SIZE

        # The HMAC covers iv + ciphertext, ie everything but the last 32 bytes.
        hmac_len = max(0, min(end, ct_end) - start)
        if hmac_len: self._hmac.update(data[:hmac_len])

        # The iv is the first 16 bytes of the token.
        if start < self.IV_SIZE:
            self._iv += data[:min(len(data), self.IV_SIZE - start)]
            if len(self._iv) == self.IV_SIZE and self._decryptor is None:
                self._decryptor = _stream_cbc_decryptor(self._encryption_key, self._iv)

        # Ciphertext spans bytes [16, total_size-32).
        out = b""
        ct_start = max(start, self.IV_SIZE)
        ct_stop  = min(end, ct_end)
        if ct_stop > ct_start:
            self._carry += data[ct_start-start:ct_stop-start]
            aligned = len(self._carry) - (len(self._carry) % self.BLOCK_SIZE)
            if aligned:
                out += self._decryptor.update(self._carry[:aligned])
                self._carry = self._carry[aligned:]

        # The last 32 bytes are the HMAC trailer.
        if end > ct_end:
            self._trailer += data[max(0, ct_end-start):]

        self._fed = end

        # Hold back the final block for PKCS7 unpadding in finalize().
        if out:
            buf  = self._tail + out
            keep = min(self.TAIL_HOLD, len(buf))
            self._tail = buf[len(buf)-keep:]
            return buf[:len(buf)-keep]
        return b""

    def finalize(self):
        """
        Verifies the HMAC and unpads the plaintext. Returns the remaining
        plaintext tail, or raises ``ValueError`` if the token is invalid
        or incomplete. All plaintext emitted by ``update()`` must only be
        trusted after this returns successfully.
        """
        if self._finalized: raise ValueError("Token stream already finalized")
        if self._fed != self.total_size: raise ValueError("Token stream incomplete")
        self._finalized = True

        if not HMAC.compare_digest(self._trailer, self._hmac.digest()):
            raise ValueError("Token stream HMAC was invalid")
        if self._carry:
            raise ValueError("Token stream ended on an unaligned block")
        self._decryptor.finalize()

        return PKCS7.unpad(self._tail)


def _stream_cbc_decryptor(key, iv):
    import RNS.Cryptography.Provider as cp
    if cp.PROVIDER != cp.PROVIDER_PYCA:
        raise ValueError("Streaming token decryption requires the pyca provider")

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    import RNS.vendor.platformutils as pu
    if pu.cryptography_old_api():
        from cryptography.hazmat.backends import default_backend
        return Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).decryptor()
    else:
        return Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
