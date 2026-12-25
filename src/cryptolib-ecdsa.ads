with Ada.Streams;
with CryptoLib.Errors;
with CryptoLib.Random;

--  @summary Constant-time RFC 6979 deterministic ECDSA for NIST P-256,
--  P-384 and P-521: signing, verification, and for P-256 and P-384 also keys.
--
--  Nonces are derived deterministically (RFC 6979 HMAC-DRBG, under the digest
--  each curve pairs with -- SHA-256/384/512);
--  all curve arithmetic is fixed-width, branchless Montgomery (see
--  CryptoLib.EC_Arith).  Signatures are returned as fixed-width big-endian
--  r and s octet strings.
--
--  Every subprogram here that takes an out buffer zeroes it before doing
--  anything else, so a status other than Ok never leaves half a signature or
--  half a public key for a caller that ignores it.
package CryptoLib.ECDSA is

   --  Deterministically sign a pre-formed message over NIST P-384 (SHA-384).
   --  @param Private_Scalar_Mpint the private scalar d, as an SSH mpint or
   --  as the curve's width in big-endian bytes; both are read, and the name
   --  is kept for the callers that pass an mpint
   --         (big-endian magnitude, optional leading 0x00 sign byte), in [1, n-1]
   --  @param Message_Bytes the message to sign (hashed internally with SHA-384)
   --  @param R_Bytes the signature component r as 48 big-endian bytes
   --  @param S_Bytes the signature component s as 48 big-endian bytes
   --  @return Ok on success, Authentication_Failed if the private scalar is
   --          invalid or no valid nonce is found, Handshake_Failed on a
   --          wrong-length output buffer, Internal_Error on a fault
   function Sign_Nistp384_Raw
     (Private_Scalar_Mpint : Ada.Streams.Stream_Element_Array;
      Message_Bytes        : Ada.Streams.Stream_Element_Array;
      R_Bytes              : out Ada.Streams.Stream_Element_Array;
      S_Bytes              : out Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  Deterministically sign a pre-formed message over NIST P-256 (SHA-256).
   --
   --  The curve arithmetic, the RFC 6979 nonce derivation and the scrubbing
   --  are the same code the other two curves run; only the curve constants
   --  and the paired digest differ.
   --  @param Private_Scalar_Mpint the private scalar d, as an SSH mpint or
   --  as the curve's width in big-endian bytes; both are read, and the name
   --  is kept for the callers that pass an mpint
   --  @param Message_Bytes the message to sign (hashed internally with SHA-256)
   --  @param R_Bytes the signature component r as 32 big-endian bytes
   --  @param S_Bytes the signature component s as 32 big-endian bytes
   --  @return Ok on success, Authentication_Failed if the private scalar is
   --          invalid or no valid nonce is found, Handshake_Failed on a
   --          wrong-length output buffer, Internal_Error on a fault
   function Sign_Nistp256_Raw
     (Private_Scalar_Mpint : Ada.Streams.Stream_Element_Array;
      Message_Bytes        : Ada.Streams.Stream_Element_Array;
      R_Bytes              : out Ada.Streams.Stream_Element_Array;
      S_Bytes              : out Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  Deterministically sign a pre-formed message over NIST P-521 (SHA-512).
   --  @param Private_Scalar_Mpint the private scalar d, as an SSH mpint or
   --  as the curve's width in big-endian bytes; both are read, and the name
   --  is kept for the callers that pass an mpint
   --         (big-endian magnitude, optional leading 0x00 sign byte), in [1, n-1]
   --  @param Message_Bytes the message to sign (hashed internally with SHA-512)
   --  @param R_Bytes the signature component r as 66 big-endian bytes
   --  @param S_Bytes the signature component s as 66 big-endian bytes
   --  @return Ok on success, Authentication_Failed if the private scalar is
   --          invalid or no valid nonce is found, Handshake_Failed on a
   --          wrong-length output buffer, Internal_Error on a fault
   function Sign_Nistp521_Raw
     (Private_Scalar_Mpint : Ada.Streams.Stream_Element_Array;
      Message_Bytes        : Ada.Streams.Stream_Element_Array;
      R_Bytes              : out Ada.Streams.Stream_Element_Array;
      S_Bytes              : out Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  Derive the public point of a P-384 private scalar, as the uncompressed
   --  SEC1 encoding 16#04# || X || Y.
   --
   --  Signing alone was enough for SSH, which carries the public key beside
   --  the signature. A certificate has to state the key it is about, so the
   --  point has to be derivable from the scalar.
   --  @param Private_Scalar_Mpint the private scalar d, as an SSH mpint or
   --  as the curve's width in big-endian bytes; both are read, and the name
   --  is kept for the callers that pass an mpint
   --  @param Public_Point 97 bytes: 16#04#, then X and Y as 48 bytes each
   --  @return Ok, Authentication_Failed for a scalar outside [1, n-1],
   --          Handshake_Failed on a wrong-length output buffer
   function Public_Nistp384_Raw
     (Private_Scalar_Mpint : Ada.Streams.Stream_Element_Array;
      Public_Point         : out Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  Generate a P-384 keypair.
   --  @param Rng the random source
   --  @param Private_Scalar the scalar d as 48 big-endian bytes
   --  @param Public_Point 97 bytes: 16#04#, then X and Y as 48 bytes each
   --  @return Ok, Handshake_Failed on a wrong-length output buffer,
   --          Internal_Error if the source will not yield a usable scalar
   function Generate_Nistp384_Keypair
     (Rng            : in out CryptoLib.Random.Random_Source;
      Private_Scalar : out Ada.Streams.Stream_Element_Array;
      Public_Point   : out Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  Generate a P-256 keypair.
   --
   --  Offered because a signing curve a caller cannot make a key for is only
   --  half a curve. Public_Key_Raw already derives the point from a scalar
   --  that came from somewhere else.
   --  @param Rng the random source
   --  @param Private_Scalar the scalar d as 32 big-endian bytes
   --  @param Public_Point 65 bytes: 16#04#, then X and Y as 32 bytes each
   --  @return Ok, Handshake_Failed on a wrong-length output buffer,
   --          Internal_Error if the source will not yield a usable scalar
   function Generate_Nistp256_Keypair
     (Rng            : in out CryptoLib.Random.Random_Source;
      Private_Scalar : out Ada.Streams.Stream_Element_Array;
      Public_Point   : out Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  Which curve a key is on.
   --  The largest DER signature any of these curves produces, in octets.
   --
   --  P-521 is the worst case: r and s are 66 octets each, each INTEGER may
   --  need a leading 16#00# when its top bit is set, so the content is
   --  2 * (2 + 1 + 66) = 138 and the SEQUENCE header takes three octets
   --  because 138 does not fit the short length form.
   Maximum_DER_Signature_Length : constant := 141;

   --  Encode a raw (r, s) pair as the DER SEQUENCE that X.509 and TLS carry.
   --
   --  The signers above return r and s as fixed-width big-endian blocks,
   --  because that is what SSH puts on the wire. Everything built on X.509 --
   --  a certificate signature, a CSR, a TLS CertificateVerify from a client
   --  certificate -- wants `SEQUENCE { r INTEGER, s INTEGER }` instead, with
   --  each INTEGER in the shortest form DER allows: leading zero octets
   --  dropped, and a single 16#00# put back when the top bit of the first
   --  remaining octet is set, so a positive value is never read as negative.
   --  Getting that wrong produces a signature that verifies nowhere.
   --
   --  Into may be longer than the result; Last says where the encoding ends,
   --  and the octets past it are left alone. Sizing Into at
   --  Maximum_DER_Signature_Length always suffices.
   --  @param R    the component r, big-endian, the curve's width
   --  @param S    the component s, big-endian, the same width as R
   --  @param Into out: the encoding, from Into'First through Last
   --  @param Last out: the last octet written, Into'First - 1 on failure
   --  @return Ok, or Handshake_Failed when R and S differ in length, either
   --    is empty or wider than a P-521 component, or Into is too small
   function Encode_DER_Signature
     (R    : Ada.Streams.Stream_Element_Array;
      S    : Ada.Streams.Stream_Element_Array;
      Into : out Ada.Streams.Stream_Element_Array;
      Last : out Ada.Streams.Stream_Element_Offset)
      return CryptoLib.Errors.Status;

   --  Decode a DER `SEQUENCE { r INTEGER, s INTEGER }` back into raw
   --  components, right-aligned in R and S and zero-padded to their width.
   --
   --  The inverse of Encode_DER_Signature, and strict about it: the encoding
   --  must be a sequence of exactly two non-negative integers with nothing
   --  after them, each in DER's minimal form, and neither may be zero or
   --  wider than the buffer it is asked to fill. A signature is attacker-
   --  supplied input, and a decoder that accepts several encodings of the
   --  same value hands one back that will not re-encode to what arrived.
   --
   --  R and S set the expected width: pass the curve's component size, 32 for
   --  P-256, 48 for P-384, 66 for P-521.
   --  @param Signature the DER encoding
   --  @param R         out: the component r, zeroed on failure
   --  @param S         out: the component s, zeroed on failure
   --  @return Ok, or Handshake_Failed when the encoding is not exactly that
   function Decode_DER_Signature
     (Signature : Ada.Streams.Stream_Element_Array;
      R         : out Ada.Streams.Stream_Element_Array;
      S         : out Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   type Curve_Id is (Nistp256, Nistp384, Nistp521);

   --  Which digest a signature was made with.
   --
   --  Separate from the curve on purpose. An ECDSA signature algorithm names
   --  only the hash -- ecdsa-with-SHA256 says nothing about the curve -- and
   --  a P-521 key signing with SHA-256 is an ordinary, legal combination that
   --  a verifier pairing the two would refuse.
   type Digest_Id is (SHA256, SHA384, SHA512);

   --  Verify an ECDSA signature on any supported curve with any supported
   --  digest.
   --
   --  A digest wider than the curve's order is truncated to its leftmost
   --  octets, as ECDSA requires.
   --  @param Curve which curve the public point is on
   --  @param Digest which hash the signature was made with
   --  @param Public_Point 16#04#, then X and Y, each the curve's width
   --  @param Message_Bytes the signed message, hashed here
   --  @param R_Bytes the signature component r, the curve's width
   --  @param S_Bytes the signature component s, the curve's width
   --  @return Ok when the signature is that key's over that message,
   --          Authentication_Failed when it is not, Handshake_Failed on a
   --          wrong-length input
   function Verify_Signature
     (Curve         : Curve_Id;
      Digest        : Digest_Id;
      Public_Point  : Ada.Streams.Stream_Element_Array;
      Message_Bytes : Ada.Streams.Stream_Element_Array;
      R_Bytes       : Ada.Streams.Stream_Element_Array;
      S_Bytes       : Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  Verify an ECDSA signature given the digest of the signed message.
   --
   --  For a caller that hashed the message itself, as one does a message too
   --  large to hold, or under a digest this package does not name: a CMS
   --  signature's content digest (RFC 5652 5.4), SHA-1 included. The digest
   --  is used as ECDSA uses one, its leftmost bits up to the order's width.
   --  Which digest it is, and whether that digest is strong enough, is the
   --  caller's to know: nothing here can tell.
   --  @param Curve which curve the public point is on
   --  @param Digest_Bytes the digest of the signed message
   --  @param Public_Point 16#04#, then X and Y, each as wide as the curve
   --  @param R_Bytes the signature component r, as wide as the curve
   --  @param S_Bytes the signature component s, as wide as the curve
   --  @return Ok when the signature is that key's over a message with that
   --          digest, Authentication_Failed when it is not, Handshake_Failed
   --          on a wrong-length input or an empty digest
   function Verify_Digest
     (Curve         : Curve_Id;
      Digest_Bytes  : Ada.Streams.Stream_Element_Array;
      Public_Point  : Ada.Streams.Stream_Element_Array;
      R_Bytes       : Ada.Streams.Stream_Element_Array;
      S_Bytes       : Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  The public point a private scalar implies, on any supported curve.
   --
   --  Offered for every curve because deciding whether a private key belongs
   --  to a certificate means deriving its public key and comparing, and a
   --  caller that can do that on one curve and not another has to report the
   --  difference rather than the answer.
   --  @param Curve which curve the scalar belongs to
   --  @param Private_Scalar_Mpint the scalar d, as an SSH mpint or as the
   --  curve's width in big-endian bytes
   --  @param Public_Point receives 16#04#, then X and Y, each the curve's
   --  width; 65, 97 or 133 octets
   --  @return Ok on success, Handshake_Failed on a wrong-length output,
   --          Authentication_Failed when the scalar is not one
   function Public_Key_Raw
     (Curve                : Curve_Id;
      Private_Scalar_Mpint : Ada.Streams.Stream_Element_Array;
      Public_Point         : out Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  Verify a P-256 signature against a public point.
   --  @param Public_Point 65 bytes: 16#04#, then X and Y as 32 bytes each
   --  @param Message_Bytes the signed message (hashed internally with SHA-256)
   --  @param R_Bytes the signature component r as 32 big-endian bytes
   --  @param S_Bytes the signature component s as 32 big-endian bytes
   --  @return Ok when the signature is that key's over that message,
   --          Authentication_Failed when it is not, Handshake_Failed on a
   --          wrong-length input
   function Verify_Nistp256_Raw
     (Public_Point  : Ada.Streams.Stream_Element_Array;
      Message_Bytes : Ada.Streams.Stream_Element_Array;
      R_Bytes       : Ada.Streams.Stream_Element_Array;
      S_Bytes       : Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  Verify a P-521 signature against a public point.
   --  @param Public_Point 133 bytes: 16#04#, then X and Y as 66 bytes each
   --  @param Message_Bytes the signed message (hashed internally with SHA-512)
   --  @param R_Bytes the signature component r as 66 big-endian bytes
   --  @param S_Bytes the signature component s as 66 big-endian bytes
   --  @return Ok when the signature is that key's over that message,
   --          Authentication_Failed when it is not, Handshake_Failed on a
   --          wrong-length input
   function Verify_Nistp521_Raw
     (Public_Point  : Ada.Streams.Stream_Element_Array;
      Message_Bytes : Ada.Streams.Stream_Element_Array;
      R_Bytes       : Ada.Streams.Stream_Element_Array;
      S_Bytes       : Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

   --  Verify a P-384 signature against a public point.
   --  @param Public_Point 97 bytes: 16#04#, then X and Y as 48 bytes each
   --  @param Message_Bytes the signed message (hashed internally with SHA-384)
   --  @param R_Bytes the signature component r as 48 big-endian bytes
   --  @param S_Bytes the signature component s as 48 big-endian bytes
   --  @return Ok when the signature is that key's over that message,
   --          Authentication_Failed when it is not, Handshake_Failed on a
   --          wrong-length input
   function Verify_Nistp384_Raw
     (Public_Point  : Ada.Streams.Stream_Element_Array;
      Message_Bytes : Ada.Streams.Stream_Element_Array;
      R_Bytes       : Ada.Streams.Stream_Element_Array;
      S_Bytes       : Ada.Streams.Stream_Element_Array)
      return CryptoLib.Errors.Status;

end CryptoLib.ECDSA;
